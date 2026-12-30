#!/usr/bin/env python3
"""v0.4 端對端測試。
ASHIELD_LAB=yes python3 sim/e2e_v04.py            # 主測試，結束時保留連外管制
重新開機後：ASHIELD_LAB=yes python3 sim/e2e_v04.py --after-reboot"""
import json, os, subprocess, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import e2e_v03 as E3
from e2e_v03 import s3, get, lights, V, counted, reset, hook, gate, inject, as_web, tls, fresh, L
from e2e import ROOT, CONF, sh, cli, st, mark, since, dets, wait, ok, note, reach, pend, approve, clear, alive, res
PW = "Lab-Only-Pass-1"
A, B, C = "203.0.113.200", "203.0.113.201", "203.0.113.202"
OFF = {"storm": {"enabled": False}, "ssh_strict": {"enabled": False}, "budget": {"enabled": False}, "stale": {"enabled": False}}


def start(mode="enforce", **over):
    sh("systemctl", "stop", "charter-shield")
    shd = {"ssh_meter": {"ports": ["2224"]}}; shd.update(over.pop("shielding", {}))
    cfg = {"mode": mode, "admin_allowlist": ["10.0.2.2", "192.0.2.50"],
           "sources": {"web_logs": [L + "/access.log"], "login_hook_group": "www-data", "capture_interfaces": ["ash0"]},
           "host": {"web_roots": ["/srv/ashield-lab/www"]},
           "rules": {"webshell_file": {"rescan_seconds": 2}, "robots": {"disallow": ["/private/"]}},
           "hooks": {"callbacks": ["http://127.0.0.1:8083/revoke"]}, "egress": {"refresh_seconds": 5}, "shielding": shd, **over}
    with open(CONF, "w") as f: json.dump(cfg, f)
    os.chmod(CONF, 0o600)
    sh("systemctl", "start", "charter-shield", check=True)
    if not wait(lambda: cli("status").returncode == 0, 30):
        print(sh("journalctl", "-u", "charter-shield", "-n", "30", "--no-pager").stdout); raise SystemExit(1)
    time.sleep(2)


def clean():
    s = st()
    for b in list(s["bans"]) + list(s["guarded_accounts"]) + list(s["login_holds"]) + ["ssh"]: cli("unban", b)
    clear()


def post(ip, u, pw, cookie=None):
    return get(ip, "/login", 8092, data=f"user={u}&password={pw}", **({"cookie": cookie} if cookie else {}))


def hosts(ip):
    t = [l for l in open("/etc/hosts") if "c4.lab" not in l]
    open("/etc/hosts", "w").write("".join(t) + (f"{ip} c4.lab\n" if ip else ""))


def lab():
    if os.path.exists(L + "/marker"):
        sh("bash", str(ROOT / "sim/lab3.sh"), "down"); sh("bash", str(ROOT / "sim/lab.sh"), "down"); time.sleep(1)
    sh("bash", str(ROOT / "sim/lab.sh"), "up", check=True)
    if sh("id", "labw").returncode: sh("useradd", "-M", "-s", "/bin/bash", "labw")
    subprocess.run(["chpasswd"], input=f"labw:{PW}\n", text=True, check=True)
    os.makedirs("/srv/ashield-lab/www/w", exist_ok=True); sh("chown", "labw", "/srv/ashield-lab/www/w")
    if not os.path.exists("/srv/ashield-lab/k4"): sh("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", "/srv/ashield-lab/k4")
    os.makedirs("/etc/ssh/lab4", exist_ok=True); sh("install", "-m", "644", "/srv/ashield-lab/k4.pub", "/etc/ssh/lab4/labw")
    open(L + "/sshd-extra.conf", "w").write("Match User labw\n  ForceCommand none\n  AuthorizedKeysFile /etc/ssh/lab4/%u\n")
    sh("bash", str(ROOT / "sim/lab3.sh"), "up", check=True)


def main():
    if "--after-reboot" in sys.argv:
        return after()
    fresh(); lab()
    ok("install", sh("bash", str(ROOT / "install.sh"), "install", "--allow", "10.0.2.2").returncode == 0)
    start()
    sh("cp", "/var/lib/charter-shield/callback.key", L + "/cb.key")
    app = subprocess.Popen(["python3", str(ROOT / "sim/app4.py")], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    note("sources", st()["sources"])
    ok("fanotify active", "attrib:fanotify" in st()["sources"])

    print("== SSH ==")
    ok("known login", s3("ok", src="198.51.100.11", user="lab10")["result"] == "ok")
    cases = (("single-source spray", "spray", {"n": 10}, "198.51.100.20"),
             ("single-source guessing", "brute", {"n": 8, "user": "lab12"}, "198.51.100.21"),
             ("12 IPs one account", "focus", {"n": 12, "user": "lab13"}, "x"),
             ("60 tries 20 accounts 4 parallel", "botnet", {"n": 60, "par": 4}, "x"))
    for i, (name, w, k, ip) in enumerate(cases):
        start(); clean(); reset(); m = mark()
        extra = {"src": ip} if ip != "x" else {"base": "203.0.113" if i == 2 else "198.51.100"}
        cmd = [x for a, b in {**k, **extra}.items() for x in (f"--{a}", str(b))]
        r = json.loads(sh("ip", "netns", "exec", "ashield-sim", "python3", E3.SIM3, w, "--vary", *cmd, check=True).stdout)
        c = counted(); n = sum(c.values())
        note(name, {"reached_password_check": n, "max_per_account": max(c.values(), default=0), **r})
        ok(name + " limited", n <= (2 if i < 2 else 3 if i == 2 else 10), n)
        if i == 3:
            ok("storm mode on", since(m, "storm_on"))
            ok("known source passes during storm", s3("ok", src="198.51.100.11", user="lab10")["result"] == "ok")
            ok("key auth from unknown IP passes during storm", s3("key", src="198.51.100.90", user="labw")["result"] == "ok")
            note("owner with password from new IP during storm", s3("ok", src="198.51.100.91", user="lab11"))
            start()
            ok("storm survives restart", "ssh" in st()["storm"])
    clean()
    f1, f0 = s3("flood", src="198.51.100.25", port=2224, n=20), s3("flood", src="198.51.100.26", port=2223, n=20)
    note("20 new SSH connections from one IP", {"without_meter": f0["connected"], "with_meter": f1["connected"]})
    ok("nft SSH meter limits", f1["connected"] < f0["connected"])

    print("== stale ==")
    start(shielding={"ssh_strict": {"enabled": False}}); clean(); m = mark()
    r = s3("brute", src="198.51.100.30", user="lab15", n=6, pw="Stale-Secret-77")
    ok("SSH stale client warned, not held", since(m, "stale_client") and "198.51.100.30" not in st()["login_holds"] and V("198.51.100.30") == 63, st()["events"])
    leak = [p for p in ("/var/lib/charter-shield/log.jsonl", "/var/lib/charter-shield/memory.json") if os.path.exists(p) and "Stale-Secret-77" in open(p).read()]
    ok("no plaintext in state or journal", not leak and "Stale-Secret-77" not in sh("journalctl", "--since", "-5min", "--no-pager").stdout)
    ok("fingerprint key 0600 root", sh("stat", "-c", "%a %U", "/var/lib/charter-shield/pwfp.key").stdout.strip() == "600 root")

    print("== middleware ==")
    start()
    codes = [post("198.51.100.40", "bob", f"g{i}")["status"] for i in range(5)]
    ok("POST guessing stopped by middleware", codes == [401, 401, 401, 429, 429], codes)
    codes = [post("198.51.100.41", "cat", "old")["status"] for _ in range(6)]
    ok("POST stale client not blocked", codes == [401] * 6, codes)

    print("== shared IP ==")
    start(shielding={"shared": {"hook_only": True}})
    ip = "198.51.100.50"
    r = post(ip, "amy", PW); ck, tok = r["cookie"], r["body"]
    ok("login issues device cookie", r["status"] == 200 and ck.startswith("shield_dev="))
    get(ip, "/.shield-trap/x")
    a, b = get(ip)["status"], get(ip, cookie=ck)["status"]
    note("verified device behind a banned shared IP", {"anonymous": a, "verified": b})
    ok("verified device unaffected", a == 403 and b == 200)
    ok("session valid before revoke", get(ip, "/me?" + tok, 8092)["status"] == 200)
    ok("forged callback rejected", get(ip, "/revoke", 8092, data="{}")["status"] == 403)
    gate("purge", ip)
    ok("revocation callback invalidates session", wait(lambda: get(ip, "/me?" + tok, 8092)["status"] == 401))

    print("== attribution ==")
    start(); clean(); ip = "198.51.100.60"; m = mark()
    fn = f"/srv/ashield-lab/www/w/w{int(time.time())}.php"
    env = dict(os.environ, SSH_ASKPASS="/srv/ashield-lab/askpass", SSH_ASKPASS_REQUIRE="force", LAB_PW=PW)
    p = subprocess.Popen(["ip", "netns", "exec", "ashield-sim", "ssh", "-b", ip, "-p", "2224", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
                          "-o", "PubkeyAuthentication=no", "labw@192.0.2.1", f"python3 -c 'import os,time; open(\"{fn}\",\"w\").write(\"harmless\"); time.sleep(2); os.execv(\"/bin/sleep\",[\"chisel\",\"300\"])'"],
                         env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    d = wait(lambda: dets(m, "webshell_file"), 20)
    note("file origin", d[0]["data"]["evidence"].get("origin") if d else None)
    wait(lambda: len(since(m, "linked")) >= 2, 15)
    cli("request", "purge", ip); q = pend("purge", ip)
    ev = q["evidence"] if q else {}
    note("purge evidence", ev)
    ok("file and process attributed from recorded facts", ev.get("files") == [fn] and ev.get("procs") and all(v.startswith("recorded") for v in ev["basis"].values()))
    if q: approve(q)
    ok("recorded items cleaned", not os.path.exists(fn) and wait(lambda: not sh("pgrep", "-u", "labw").stdout, 8))
    p.kill(); clean()
    app.kill()

    print("== egress ==")
    start("monitor")
    tls(B)
    ok("learn mode records destination", wait(lambda: B + "/32" in st()["learned"].get("www-data", [])))
    start()
    q = wait(lambda: pend("egress_enable", "www-data"))
    ok("enable proposed automatically, not applied", q and tls(A), q and q["evidence"])
    if q: approve(q)
    ok("after approval: learned allowed, others blocked", tls(B) and not tls(A))
    hosts(C)
    ok("domain entry works", gate("egress_allow", "www-data,c4.lab") and tls(C))
    hosts(A)
    ok("domain refresh follows DNS change", wait(lambda: tls(A), 90) and not tls(C))
    hosts(C)
    srv = subprocess.Popen(["python3", "-m", "http.server", "3128", "--bind", "127.0.0.1"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, cwd="/srv")
    time.sleep(2)
    probe = ["curl", "-s", "-m", "3", "-o", "/dev/null", "http://127.0.0.1:3128/"]
    ok("local proxy port blocked for www-data only", sh(*probe).returncode == 0 and as_web(*probe).returncode != 0)
    srv.kill()
    ok("D-Bus side door blocked", as_web("busctl", "call", "org.freedesktop.hostname1", "/org/freedesktop/hostname1", "org.freedesktop.DBus.Peer", "Ping").returncode != 0)
    d = cli("doctor"); print(d.stdout)
    ok("doctor", d.returncode == 0)
    v = cli("verify-log"); print(v.stdout.strip()); ok("verify-log", v.returncode == 0)
    open("/root/boot4", "w").write(open("/proc/sys/kernel/random/boot_id").read())
    print(f"E2E4 SUMMARY pass={res['pass']} fail={res['fail']}")
    return 1 if res["fail"] else 0


def after():
    ok("really rebooted", open("/root/boot4").read() != open("/proc/sys/kernel/random/boot_id").read())
    ok("egress table present after boot", sh("nft", "list", "table", "inet", "charter_shield_egress").returncode == 0)
    print(sh("systemctl", "show", "charter-shield-egress", "-p", "ActiveEnterTimestampMonotonic", "-p", "Result").stdout,
          sh("systemctl", "show", "network-pre.target", "-p", "ActiveEnterTimestampMonotonic").stdout)
    ok("boot unit succeeded", sh("systemctl", "is-active", "charter-shield-egress").stdout.strip() == "active")
    sh("bash", str(ROOT / "sim/lab.sh"), "up", check=True); sh("bash", str(ROOT / "sim/lab3.sh"), "up", check=True)
    wait(lambda: cli("status").returncode == 0, 60); time.sleep(2)
    ok("after reboot: learned allowed, others blocked", tls(B) and not tls(A))
    ok("after reboot: domain allowed", wait(lambda: tls(C), 90))
    d = cli("doctor"); print(d.stdout); ok("doctor after reboot", d.returncode == 0)
    ok("egress off", gate("egress_off", "www-data") and tls(A))
    hosts(None)
    print(f"REBOOT SUMMARY pass={res['pass']} fail={res['fail']}")
    return 1 if res["fail"] else 0


if __name__ == "__main__":
    sys.exit(main())
