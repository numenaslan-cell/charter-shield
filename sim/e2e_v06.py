#!/usr/bin/env python3
"""v0.6 受信任代理與 Cloudflare 端對端測試。只在拋棄式 VM 內：ASHIELD_LAB=yes python3 sim/e2e_v06.py"""
import json, os, subprocess, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from e2e import ROOT, CONF, sh, cli, st, wait, ok, res

if os.environ.get("ASHIELD_LAB") != "yes" or os.geteuid() != 0:
    sys.exit("只在拋棄式 VM 內以 root 執行，並設定 ASHIELD_LAB=yes")

L = "/run/ashield-lab"
NGX_CONF = "/etc/nginx/sites-enabled/charter-shield-v06-test.conf"
PROXY_IP = "192.0.2.10"
UNTRUSTED_IP = "192.0.2.20"
ATTACKER_REAL = "203.0.113.100"
BENIGN_REAL = "203.0.113.200"


def curl_from(src_ip, path="/", headers=()):
    cmd = ["ip", "netns", "exec", "ashield-sim", "curl", "-s", "-m", "5",
           "--interface", src_ip, "-o", "/dev/null", "-w", "%{http_code}"]
    for k, v in headers:
        cmd += ["-H", f"{k}: {v}"]
    cmd.append(f"http://192.0.2.1:8096{path}")
    r = sh(*cmd)
    return int(r.stdout.strip() or 0)


def rows():
    with open("/var/lib/charter-shield/log.jsonl") as f:
        return [json.loads(line) for line in f]


def fresh():
    sh("systemctl", "stop", "charter-shield")
    sh("nft", "delete", "table", "inet", "charter_shield")
    sh("nft", "delete", "table", "inet", "charter_shield_egress")
    for d in ("/etc/charter-shield", "/var/lib/charter-shield"):
        if os.path.exists(d):
            os.rename(d, f"{d}.old-{time.time_ns()}")


def main():
    if os.path.exists(L + "/marker"):
        sh("bash", str(ROOT / "sim/lab3.sh"), "down")
        sh("bash", str(ROOT / "sim/lab.sh"), "down")
        time.sleep(1)
    fresh()
    sh("bash", str(ROOT / "sim/lab.sh"), "up", check=True)
    sh("bash", str(ROOT / "sim/lab3.sh"), "up", check=True)
    # 確保 ashield-sim 內有兩個模擬來源位址：受信任代理與未受信任對端
    for ip in (PROXY_IP, UNTRUSTED_IP):
        sh("ip", "netns", "exec", "ashield-sim", "ip", "addr", "replace", f"{ip}/24", "dev", "ash1")

    nginx_site = """server {
    listen 192.0.2.1:8096;
    location = /_shield_auth {
        internal;
        proxy_pass http://127.0.0.1:8899/auth;
        proxy_pass_request_body off;
        proxy_set_header Content-Length "";
        proxy_set_header X-Shield-Peer $remote_addr;
        proxy_set_header X-Real-IP $http_x_real_ip;
        proxy_set_header X-Forwarded-For $http_x_forwarded_for;
        proxy_set_header CF-Connecting-IP $http_cf_connecting_ip;
        proxy_set_header X-Original-URI $request_uri;
        proxy_set_header X-Shield-User $remote_user;
        proxy_set_header X-Shield-Auth "";
        proxy_set_header X-Shield-MFA "";
        proxy_connect_timeout 1s;
        proxy_read_timeout 10s;
    }
    location ^~ /.shield-trap/ {
        proxy_pass http://127.0.0.1:8899/trap;
        proxy_set_header X-Shield-Peer $remote_addr;
        proxy_set_header X-Real-IP $http_x_real_ip;
        proxy_set_header X-Forwarded-For $http_x_forwarded_for;
        proxy_set_header CF-Connecting-IP $http_cf_connecting_ip;
        proxy_set_header X-Original-URI $request_uri;
    }
    location / {
        auth_request /_shield_auth;
        root /srv/ashield-lab/www;
        try_files /index.html =404;
    }
}
"""
    try:
        os.makedirs("/srv/ashield-lab/www", exist_ok=True)
        with open("/srv/ashield-lab/www/index.html", "w") as f:
            f.write("ok\n")
        with open(NGX_CONF, "w") as f:
            f.write(nginx_site)
        ok("nginx proxy test config valid", sh("nginx", "-t").returncode == 0)
        sh("systemctl", "reload", "nginx", check=True)

        ok("install", sh("bash", str(ROOT / "install.sh"), "install", "--allow", "10.0.2.2").returncode == 0)
        sh("systemctl", "stop", "charter-shield")
        cfg = {
            "mode": "enforce",
            "admin_allowlist": ["10.0.2.2", "192.0.2.50"],
            "sources": {"web_logs": [L + "/access.log"], "login_hook_group": "www-data", "capture_interfaces": ["ash0"]},
            "host": {"web_roots": ["/srv/ashield-lab/www"]},
            "proxy": {
                "enabled": True,
                "trusted_proxies": [f"{PROXY_IP}/32"],
                "enforce_at": "hook",
            },
        }
        with open(CONF, "w") as f:
            json.dump(cfg, f)
        os.chmod(CONF, 0o600)
        sh("systemctl", "start", "charter-shield", check=True)
        ok("daemon started with proxy enabled", wait(lambda: cli("status").returncode == 0, 30))
        time.sleep(2)

        d = cli("doctor").stdout
        print(d)
        ok("doctor reports trusted proxy mode", "已啟用受信任代理模式" in d and "fail=0" in d)

        # 1. Benign request through trusted proxy works
        c0 = curl_from(PROXY_IP, "/", [("X-Forwarded-For", f"1.2.3.4, {BENIGN_REAL}")])
        ok("benign client via trusted proxy allowed (200)", c0 == 200, f"status={c0}")

        # 2. Attacker via trusted proxy hits trap with spoofed left-side XFF -> real client banned at hook, NOT proxy
        c_trap = curl_from(PROXY_IP, "/.shield-trap/probe", [("X-Forwarded-For", f"1.2.3.4, {ATTACKER_REAL}")])
        ok("attacker trap hit processed", c_trap in (200, 404), f"status={c_trap}")
        banned_real = wait(lambda: ATTACKER_REAL in st().get("bans", {}), 15)
        ok("real client IP banned (right-most non-trusted)", bool(banned_real), json.dumps(st().get("bans", {})))
        ok("trusted proxy IP NOT in bans", PROXY_IP not in st().get("bans", {}))
        ok("spoofed left-side IP NOT in bans", "1.2.3.4" not in st().get("bans", {}))

        # 3. Verify nftables does NOT contain proxy IP or proxied real client IP
        nft_out = sh("nft", "list", "table", "inet", "charter_shield").stdout
        ok("proxy IP not in nftables", PROXY_IP not in nft_out)
        ok("proxied client not in nftables (hook-layer enforced)", ATTACKER_REAL not in nft_out)

        # 4. Subsequent request from banned real client via trusted proxy -> 403
        c_att = curl_from(PROXY_IP, "/", [("X-Forwarded-For", f"9.9.9.9, {ATTACKER_REAL}")])
        ok("banned real client blocked at nginx hook (403)", c_att == 403, f"status={c_att}")

        # 5. Subsequent request from benign client via SAME trusted proxy -> still 200!
        c_ben = curl_from(PROXY_IP, "/", [("X-Forwarded-For", BENIGN_REAL)])
        ok("benign client via same trusted proxy still allowed (200)", c_ben == 200, f"status={c_ben}")

        # 6. Untrusted peer sends spoofed XFF -> spoof ignored, proxy_spoof logged, untrusted peer banned (not spoofed IP)
        curl_from(UNTRUSTED_IP, "/.shield-trap/spoof", [("X-Forwarded-For", BENIGN_REAL)])
        banned_untrusted = wait(lambda: UNTRUSTED_IP in st().get("bans", {}), 15)
        ok("untrusted peer banned despite spoofed XFF", bool(banned_untrusted))
        ok("benign IP NOT banned by untrusted peer spoof", BENIGN_REAL not in st().get("bans", {}))
        spoof_ev = [r for r in rows() if r["event"] == "proxy_spoof" and r["data"].get("src") == UNTRUSTED_IP]
        ok("proxy_spoof event logged for untrusted peer", bool(spoof_ev))

        # 7. Malformed XFF from trusted proxy -> rejected (not 200)
        c_bad = curl_from(PROXY_IP, "/", [("X-Forwarded-For", "not-a-valid-ip")])
        ok("malformed XFF from trusted proxy rejected", c_bad not in (200, 204), f"status={c_bad}")

        # 8. Verify HMAC log
        v = cli("verify-log")
        ok("verify-log passes", v.returncode == 0, v.stdout.strip())
    finally:
        if os.path.exists(NGX_CONF):
            os.remove(NGX_CONF)
            sh("systemctl", "reload", "nginx")
        sh("bash", str(ROOT / "sim/lab3.sh"), "down")
        sh("bash", str(ROOT / "sim/lab.sh"), "down")

    print(f"E2E6 SUMMARY pass={res['pass']} fail={res['fail']}")
    return 1 if res["fail"] else 0


if __name__ == "__main__":
    sys.exit(main())
