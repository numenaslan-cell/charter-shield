#!/usr/bin/env python3
"""v0.7.0 端對端測試（Debian 13 Lab VM）：驗證 (a)-(h) 全部強化項目。
用法：ASHIELD_LAB=yes python3 sim/e2e_v07.py"""
import json, os, socket, subprocess, sys, time
from pathlib import Path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import e2e as E
from e2e import ROOT, CONF, sh, cli, st, mark, since, dets, wait, ok, note, clear, res

L = "/run/ashield-lab"


def start(extra=None):
    sh("systemctl", "stop", "charter-shield")
    cfg = {
        "mode": "enforce",
        "admin_allowlist": ["10.0.2.2", "192.0.2.50"],
        "sources": {"web_logs": [L + "/access.log"], "login_hook_group": "www-data", "capture_interfaces": ["ash0"]},
        "host": {"web_roots": ["/srv/ashield-lab/www"]},
        "hooks": {"http_unix_socket": "/run/charter-shield/auth.sock", "http_group": "www-data", "http_listen": "127.0.0.1:8899"},
        "jitter": {"enabled": True, "max_pct": 0.20, "seed": "lab-v07-seed"},
    }
    if extra:
        cfg.update(extra)
    with open(CONF, "w") as f:
        json.dump(cfg, f)
    os.chmod(CONF, 0o600)
    sh("systemctl", "start", "charter-shield", check=True)
    if not wait(lambda: cli("status").returncode == 0, 30):
        print(sh("journalctl", "-u", "charter-shield", "-n", "30", "--no-pager").stdout)
        raise SystemExit(1)
    time.sleep(2)


def unix_http(sock_path, req_bytes):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(5)
    s.connect(sock_path)
    s.sendall(req_bytes)
    resp = s.recv(4096).decode("utf-8", "replace")
    s.close()
    return resp


def main():
    if os.environ.get("ASHIELD_LAB") != "yes":
        raise SystemExit("僅限於隔離實驗 VM 執行（ASHIELD_LAB=yes）")
    print("== v0.7.0 E2E: hardening (a)-(h) ==")
    start()

    # (a) Unix socket auth_request + SO_PEERCRED + doctor checks
    resp = unix_http("/run/charter-shield/auth.sock", b"GET /auth HTTP/1.1\r\nHost: localhost\r\nX-Real-IP: 198.51.100.12\r\n\r\n")
    ok("(a) Unix socket auth_request returns 204 for clean peer", "204" in resp, resp.splitlines()[0] if resp else "")
    d = cli("doctor").stdout
    ok("(a) doctor reports PASS for Unix socket", "PASS auth_request Unix socket" in d)
    ok("(a) doctor warns on legacy TCP 127.0.0.1:8899", "WARN 舊版 TCP auth_request" in d)

    # (f) Per-install threshold jitter
    s = st()
    ok("(f) jitter_hash present in status (16 hex)", len(s.get("jitter_hash", "")) == 16, s.get("jitter_hash"))
    ok("(f) doctor shows jitter hash (never raw thresholds)", f"雜湊 {s.get('jitter_hash')}" in d)

    # (b) IPv6 /64 aggregation & real nftables ban6 interval+timeout
    nft_ban6 = sh("nft", "list", "set", "inet", "charter_shield", "ban6").stdout
    ok("(b) nft ban6 set has interval + timeout flags", "interval" in nft_ban6 and "timeout" in nft_ban6)
    probes = ["/.env", "/.git/config", "/wp-login.php", "/phpmyadmin/", "/.aws/credentials", "/etc/passwd"]
    with open(L + "/access.log", "a") as f:
        for i, pth in enumerate(probes, 1):
            f.write(f'2001:db8:7777:1::{i} - - [30/Dec/2026:00:00:00 +0000] "GET {pth} HTTP/1.1" 404 1 "-" "x" msec={time.time():.3f}\n')
    ok("(b) IPv6 /64 aggregated and banned in nft", wait(lambda: "2001:db8:7777:1::/64" in st()["bans"], 15))
    nft_ban6_after = sh("nft", "list", "set", "inet", "charter_shield", "ban6").stdout
    ok("(b) nft ban6 contains /64 prefix", "2001:db8:7777:1::/64" in nft_ban6_after)
    ok("(b) unban single IPv6 releases /64 ban", cli("unban", "2001:db8:7777:1::99").returncode == 0 and "2001:db8:7777:1::/64" not in st()["bans"])

    # (c) Anti-SYN-spoof: unconfirmed SYN portscan only rate-limits, never bans
    m = mark()
    E.sim("scan", "--src", "198.51.100.188", "--n", 40, "--gap", 0.03)
    ok("(c) SYN-only portscan detected", wait(lambda: dets(m, "portscan", "198.51.100.188"), 15))
    st_now = st()
    ok("(c) SYN-only source NOT banned (anti-spoof)", "198.51.100.188" not in st_now["bans"])
    ok("(c) SYN-only source rate-limited instead", "198.51.100.188" in st_now["rate_limited"])
    cli("unban", "198.51.100.188")

    # (d) Privilege split helper + systemd hardening
    helper_p = subprocess.Popen(["/usr/local/bin/charter-shield", "helper"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    ok("(d) priv helper socket created", wait(lambda: os.path.exists("/run/charter-shield/priv.sock"), 10))
    from charter_shield import priv_helper
    pc = priv_helper.PrivClient("/run/charter-shield/priv.sock")
    ok("(d) priv helper ping & nft_exists succeed", pc.exists() is True)
    pc.ban("198.51.100.189", 60)
    ok("(d) priv helper nft_ban applied in kernel", "198.51.100.189" in sh("nft", "list", "set", "inet", "charter_shield", "ban4").stdout)
    pc.remove("ban", "198.51.100.189")
    bad_rejected = False
    try:
        pc.call("not_allowed_op")
    except RuntimeError:
        bad_rejected = True
    ok("(d) priv helper rejects non-allowlisted op", bad_rejected)
    helper_p.terminate(); helper_p.wait(timeout=5)
    svc_props = sh("systemctl", "show", "charter-shield", "-p", "ProtectSystem,NoNewPrivileges,PrivateTmp,ProtectControlGroups,LockPersonality").stdout
    ok("(d) systemd service hardening active", "ProtectSystem=strict" in svc_props and "NoNewPrivileges=yes" in svc_props)

    # (e) Cross-file HMAC log rotation
    r_rot = cli("rotate-log")
    ok("(e) rotate-log succeeds", r_rot.returncode == 0 and "已輪替" in r_rot.stdout, r_rot.stdout.strip())
    # Generate a new event in the fresh log.jsonl
    cli("request", "perm_ban", "198.51.100.190", "--reason", "post-rotation event")
    ok("(e) rotated archive + active log both exist", os.path.exists("/var/lib/charter-shield/log.000001.jsonl") and os.path.exists("/var/lib/charter-shield/log.jsonl"))
    v_res = cli("verify-log")
    ok("(e) verify-log passes across rotated files", v_res.returncode == 0 and "驗證通過" in v_res.stdout, v_res.stdout.strip())
    clear()

    # (g) Key-only SSH harden command (prereq check + approval gate, deny leaves sshd untouched)
    h_res = cli("harden", "--ssh-keys-only")
    ok("(g) harden --ssh-keys-only passes prereq and creates pending approval", h_res.returncode == 0 and "PASS" in h_res.stdout, h_res.stdout.strip())
    p_ssh = next((p for p in st()["pending"] if p["action"] == "ssh_keys_only"), None)
    ok("(g) ssh_keys_only pending request created", p_ssh is not None)
    ok("(g) sshd drop-in NOT written before approval", not os.path.exists("/etc/ssh/sshd_config.d/99-charter-shield-keys-only.conf"))
    if p_ssh:
        cli("deny", p_ssh["id"])
    ok("(g) denied ssh_keys_only leaves sshd untouched", not os.path.exists("/etc/ssh/sshd_config.d/99-charter-shield-keys-only.conf"))

    # (h) Approval-flood protection: status summary
    cli("request", "perm_ban", "198.51.100.191", "--reason", "summary test 1")
    cli("request", "perm_ban", "198.51.100.192", "--reason", "summary test 2")
    st_txt = cli("status").stdout
    ok("(h) status shows pending summary", "待審摘要" in st_txt and "perm_ban" in st_txt)
    clear()

    passed, failed = res["pass"], res["fail"]
    print(f"E2E7 SUMMARY pass={passed} fail={failed}")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
