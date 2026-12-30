#!/usr/bin/env python3
"""v0.3 端對端測試。用法：ASHIELD_LAB=yes python3 sim/e2e_v03.py"""
import json, os, re, socket, subprocess, sys, time
from collections import Counter
from pathlib import Path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import e2e as E
from e2e import ROOT, CONF, sh, cli, st, mark, since, dets, wait, ok, note, reach, pend, approve, clear, alive, res
SIM3 = str(ROOT / "sim/sim3.py")
L = "/run/ashield-lab"


def s3(w, **k):
    args = [x for a, b in k.items() for x in (f"--{a}", str(b))]
    return json.loads(sh("ip", "netns", "exec", "ashield-sim", "python3", SIM3, w, *args, check=True).stdout)
def get(ip, path="/", port=8090, **k): return s3("get", src=ip, path=path, port=port, **k)
def code(ip, path="/", port=8090): return get(ip, path, port)["status"]
def lights(s): return json.loads(cli("lights", s, "--json").stdout)
def V(s): return lights(s)["v"]
def counted(): return Counter(l.split()[1] for l in open(L + "/pamcount"))
def reset(): open(L + "/pamcount", "w").close()
def hook(**m):
    s = socket.socket(socket.AF_UNIX); s.settimeout(10); s.connect("/run/charter-shield/hook.sock")
    s.sendall((json.dumps({"service": "labweb", **m}) + "\n").encode()); r = json.loads(s.makefile().readline()); s.close(); return r
def gate(a, t):
    rid = cli("request", a, t).stdout.strip()
    p = next((p for p in st()["pending"] if p["id"] == rid), None)
    return bool(p) and approve(p).returncode == 0
def inject(ip, path, status=200, ua="x"):
    with open(L + "/access.log", "a") as f:
        f.write(f'{ip} - - [30/Dec/2026:00:00:00 +0000] "GET {path} HTTP/1.1" {status} 1 "-" "{ua}" msec={time.time():.3f}\n')
def as_web(*c): return sh("setpriv", "--reuid=www-data", "--regid=www-data", "--clear-groups", *c)
def tls(ip, who=as_web):
    return who("curl", "-sk", "-m", "4", "-o", "/dev/null", "-w", "%{http_code}", f"https://{ip}/").stdout == "200"


def start(tarpit=False, fail="open"):
    sh("systemctl", "stop", "charter-shield")
    cfg = {"mode": "enforce", "admin_allowlist": ["10.0.2.2", "192.0.2.50"],
           "sources": {"web_logs": [L + "/access.log"], "login_hook_group": "www-data", "capture_interfaces": ["ash0"]},
           "host": {"web_roots": ["/srv/ashield-lab/www"]},
           "rules": {"webshell_file": {"rescan_seconds": 2}, "robots": {"disallow": ["/private/"]},
                     "forged_ua": {"claims": ["examplebot=192.0.2.200/32"]}, "no_backoff": {"grace_seconds": 1}},
           "hooks": {"fail_mode": fail}, "shielding": {"storm": {"enabled": False}, "ssh_strict": {"enabled": False}, "budget": {"enabled": False}, "stale": {"enabled": False}}, "deception": {"tarpit": tarpit, "tarpit_seconds": 2}}
    with open(CONF, "w") as f: json.dump(cfg, f)
    os.chmod(CONF, 0o600)
    sh("systemctl", "start", "charter-shield", check=True)
    if not wait(lambda: cli("status").returncode == 0, 30):
        print(sh("journalctl", "-u", "charter-shield", "-n", "30", "--no-pager").stdout); raise SystemExit(1)
    time.sleep(2)


def fresh():
    sh("systemctl", "stop", "charter-shield")
    sh("nft", "delete", "table", "inet", "charter_shield")
    sh("nft", "delete", "table", "inet", "charter_shield_egress")   # e2e_v04 結束時刻意保留連外管制給重開機測試
    for d in ("/etc/charter-shield", "/var/lib/charter-shield"):
        if os.path.exists(d): os.rename(d, f"{d}.old-{time.time_ns()}")


def main():
    if os.path.exists(L + "/marker"):
        sh("bash", str(ROOT / "sim/lab3.sh"), "down"); sh("bash", str(ROOT / "sim/lab.sh"), "down"); time.sleep(1)
    fresh()
    other = sh("nft", "list", "table", "inet", "aigate_egress").stdout
    sh("bash", str(ROOT / "sim/lab.sh"), "up", check=True); sh("bash", str(ROOT / "sim/lab3.sh"), "up", check=True)
    ok("install", sh("bash", str(ROOT / "install.sh"), "install", "--allow", "10.0.2.2").returncode == 0)
    start()
    d = cli("doctor").stdout; print(d)
    ok("doctor warns fail-open and egress off", "WARN 掛勾為 fail-open" in d and "WARN 網頁服務帳號的連外管制未啟用" in d)

    if "--quick" not in sys.argv:
        ssh_part()
    rest()
    v = cli("verify-log"); print(v.stdout.strip()); ok("verify-log", v.returncode == 0)
    if other: ok("Messiahs aigate_egress untouched", sh("nft", "list", "table", "inet", "aigate_egress").stdout == other)
    print(f"E2E3 SUMMARY pass={res['pass']} fail={res['fail']}")
    return 1 if res["fail"] else 0


def ssh_part():
    print("== SSH via PAM ==")
    ok("PAM: valid login works", s3("ok", src="198.51.100.11", user="lab10")["result"] == "ok")
    ok("PAM: wrong password fails", s3("brute", src="198.51.100.12", user="lab11", n=1)["answered"] == 1)
    ok("uninstall refused while PAM hook is wired", "charter-shield-pam" in open("/etc/pam.d/ashield-pam").read() and sh("bash", str(ROOT / "install.sh"), "uninstall").returncode != 0)
    for name, w, k in (("unpaced SSH spray (15 tries)", "spray", {"n": 15}),
                       ("unpaced SSH guessing one account (10 tries)", "brute", {"n": 10, "user": "lab12"}),
                       ("SSH botnet on one account (12 IPs)", "focus", {"n": 12, "user": "lab13"}),
                       ("SSH botnet 60 tries over 20 accounts, 4 parallel", "botnet", {"n": 60, "par": 4})):
        out = {}
        for label, port in (("before", 2223), ("after", 2224)):
            start(); reset()
            r = s3(w, src="198.51.100.20", port=port, **k); c = counted()
            out[label] = {"reached_password_check": sum(c.values()), "max_per_account": max(c.values(), default=0), **r}
            if w == "spray":
                ev = [r for r in E.rows() if r["data"].get("target", r["data"].get("src")) == "198.51.100.20" and r["event"] in ("detection", "executed")]
                note(f"spray evidence ({label}, port {port})", {
                    "pam_service": "ashield-base (no hook)" if port == 2223 else "ashield-pam",
                    "pam_count_lines": open(L + "/pamcount").read().splitlines(),
                    "audit": [{"n": r["n"], "time": r["time"], "event": r["event"], **{x: r["data"][x] for x in ("rule", "action", "target", "seconds", "evidence") if x in r["data"]}} for r in ev[-2:]],
                    "nft_ban4": sh("nft", "list", "set", "inet", "charter_shield", "ban4").stdout,
                    "nft_drop": [l.strip() for l in sh("nft", "list", "chain", "inet", "charter_shield", "input").stdout.splitlines() if "@ban4" in l]})
            for b in list(st()["bans"]): cli("unban", b)
            for b in list(st()["guarded_accounts"]): cli("unban", b)
            cli("unban", "198.51.100.20"); cli("waive", "198.51.100.20", "all", "--reason", "lab"); clear()
        note(name, out)
        if w == "spray": ok("PAM spray stops at 5", out["after"]["reached_password_check"] == 5)
        if w == "brute": ok("PAM guessing stops at 3", out["after"]["reached_password_check"] == 3)
        if w == "focus": ok("PAM botnet on one account limited", out["after"]["reached_password_check"] <= 3)

    print("== own device ==")
    start()
    s3("brute", src="203.0.113.90", user="lab10", n=1); s3("brute", src="203.0.113.91", user="lab10", n=1)
    ok("account guard active", "lab10" in st()["guarded_accounts"])
    s3("brute", src="203.0.113.92", user="lab10", n=1)
    start()
    ok("known SSH source passes guard after daemon restart", s3("ok", src="198.51.100.11", user="lab10")["result"] == "ok")
    note("owner from a new IP over SSH during guard", s3("ok", src="198.51.100.30", user="lab10"))
    dev = "device-token-0123456789abcdef"
    hook(op="report", ip="198.51.100.40", user="amy", success=True, device=dev)
    for i in (41, 42): hook(op="report", ip=f"198.51.100.{i}", user="amy", success=False)
    hook(op="check", ip="198.51.100.43", user="amy")
    start()
    a = hook(op="check", ip="198.51.100.44", user="amy"); b = hook(op="check", ip="198.51.100.45", user="amy", device=dev)
    note("owner from new IP during guard (sync hook)", {"without_token": a, "with_token": b})
    ok("device token passes guard from new IP", not a["allow"] and b["allow"])
    ok("account lights recorded", V("acct:amy") == 59)


def rest():
    print("== lights and masks ==")
    start(); ip = "198.51.100.50"
    ok("clean source V=63, web open", V(ip) == 63 and code(ip) == 200)
    ok("admin needs authentication", code(ip, "/admin/") == 401 and code(ip, "/admin/?authed=1") == 200)
    inject(ip, "/", ua="examplebot/1.0")
    ok("forged UA clears bit 1", wait(lambda: V(ip) == 62)); cli("unban", ip)
    ok("mask: bit1 off -> web open, login closed", code(ip) == 200 and code(ip, "/login") == 403 and s3("ok", src=ip, user="lab14")["result"] == "fail")
    for _ in range(5): inject(ip, "/admin/x", 403)
    ok("admin probing clears bit 6", wait(lambda: V(ip) == 30))
    ok("mask: bit6 off -> admin closed", code(ip, "/admin/?authed=1") == 403)
    print(cli("lights", ip).stdout)
    start()
    ok("lights survive restart", V(ip) == 30)
    ok("waive restores", cli("waive", ip, "all", "--reason", "lab test").returncode == 0 and V(ip) == 63 and code(ip, "/login") == 200)

    ip = "198.51.100.51"; m = mark(); secs = []
    for i in range(3):
        get(ip, "/.shield-trap/index")
        wait(lambda: len(lights(ip)["history"]) == i + 1)
        secs += [r["data"]["seconds"] for r in since(m, "executed") if r["data"]["target"] == ip][i:]
        cli("unban", ip)
        if i == 0: ok("mask: bit4 off -> web closed", code(ip) == 403)
    ok("ban doubling 900/1800/3600", secs == [900, 1800, 3600], secs)
    p = pend("perm_ban", ip + "/32")
    ok("recidivism: closed and perm_ban requested, not executed", lights(ip)["recidivist"] and p and reach(ip) and code(ip) == 403)
    clear()

    print("== deception ==")
    ok("honey account over SSH clears bit 4", s3("brute", src="198.51.100.52", user="svc_backup_adm", n=1) and V("198.51.100.52") == 55)
    r = get("198.51.100.53", "/internal-backup-7f3a/config.ini")
    tok = re.search(r"api_key = (\S+)", r["body"]); usr = re.search(r"user = (\S+)", r["body"])
    ok("bait served, bit 4 cleared", r["status"] == 200 and tok and V("198.51.100.53") == 55)
    if tok:
        get("198.51.100.54", "/", key=tok[1])
        ok("bait token -> confirmed, perm_ban requested", pend("perm_ban", "198.51.100.54/32") and V("198.51.100.54") == 62)
        s3("brute", src="198.51.100.53", user=usr[1], n=1)
        ok("bait user over SSH -> confirmed", pend("perm_ban", "198.51.100.53/32"))
        ok("bait token not in audit log", tok[1] not in open("/var/lib/charter-shield/log.jsonl").read())
    clear()
    start(tarpit=True); cli("unban", "198.51.100.53")
    slow, fast = get("198.51.100.53"), get("198.51.100.55")
    ok("tarpit slows low-V only", slow["status"] == 403 and 2 <= slow["seconds"] < 8 and fast["seconds"] < 1.5, {"low_v": slow["seconds"], "clean": fast["seconds"]})

    print("== V=0 ==")
    start(); ip = "198.51.100.60"; m = mark()
    stay = subprocess.Popen(["ip", "netns", "exec", "ashield-sim", "python3", SIM3, "stay", "--src", ip, "--user", "labshell"], stdout=subprocess.DEVNULL)
    ok("session open", wait(lambda: sh("pgrep", "-u", "labshell", "sleep").stdout))
    fn = f"planted{int(time.time())}.php"; f = "/srv/ashield-lab/www/up/" + fn
    as_web("sh", "-c", f"echo harmless > {f}")
    wait(lambda: dets(m, "webshell_file")); clear()
    get(ip, "/up/" + fn, 8080)
    for _ in range(3): inject(ip, "/private/a")
    ok("bit 5", wait(lambda: V(ip) == 47))
    for _ in range(5): inject(ip, "/admin/a", 403)
    ok("bit 6", wait(lambda: V(ip) == 15))
    E.sim("burst", "--src", ip, "--n", 40, "--gap", 0.4)
    ok("bit 3", wait(lambda: V(ip) == 11))
    inject(ip, "/.shield-trap/a")
    ok("bit 4", wait(lambda: V(ip) == 3)); cli("unban", ip)
    pid = E.sim("host-shell")["pid"]
    wait(lambda: any(r["data"]["kind"] == "procs" for r in since(m, "linked")))
    time.sleep(1.5)
    for _ in range(11): code(ip)
    ok("bit 2", wait(lambda: V(ip) == 1))
    ok("no purge before V=0", not pend("purge"))
    get(ip, "/", key=tok[1] if tok else "x")
    p = wait(lambda: pend("purge", ip))
    ok("V=0 creates purge request", V(ip) == 0 and p, p and p["evidence"])
    print(cli("lights", ip).stdout)
    time.sleep(2)
    ok("nothing cleaned before approval", os.path.exists(f) and alive(pid) and stay.poll() is None and not hook(op="revocations", ip="127.0.0.1", user="")["revoked"])
    if p:
        ok("purge approved", approve(p).returncode == 0)
        ex = [r["data"] for r in since(m, "executed") if r["data"]["action"] == "purge"]
        note("purge result", ex)
        ok("file quarantined", not os.path.exists(f) and ex and all(os.path.exists(q) for q in ex[0]["quarantined"]) and ex[0]["quarantined"])
        ok("process killed", wait(lambda: not alive(pid), 5))
        ok("session ended", wait(lambda: not sh("pgrep", "-u", "labshell").stdout, 8), sh("ps", "-u", "labshell", "-o", "pid,stat,args").stdout)
        ok("revocation published", hook(op="revocations", ip="127.0.0.1", user="")["revoked"][0]["src"] == ip)
    stay.kill(); sh("pkill", "-f", "ssh -b " + ip); sh("pkill", "-u", "labshell"); clear()
    if alive(pid): os.kill(pid, 9)

    print("== egress ==")
    A, B = "203.0.113.200", "203.0.113.201"
    ok("before: www-data reaches TLS host", tls(A))
    rid = cli("request", "egress_on", "www-data").stdout.strip()
    ok("egress not applied before approval", tls(A))
    cli("deny", rid)
    ok("egress_on approved", gate("egress_on", "www-data"))
    ok("TLS to non-allowlisted host blocked", not tls(A))
    ok("plain TCP blocked", as_web("python3", "-c", f"import socket; socket.create_connection(('{A}',4444),3)").returncode != 0)
    ok("root unaffected", tls(A, sh))
    ok("inbound web still served", reach("198.51.100.70") and code("198.51.100.70") == 200)
    ok("allow one host", gate("egress_allow", f"www-data,{B}") and tls(B) and not tls(A))
    ok("DNS to allowed host blocked", as_web("python3", "-c", f"import socket; socket.socket(2,2).sendto(b'x',('{B}',53))").returncode != 0)
    d = cli("doctor").stdout; print(d)
    ok("doctor checks egress", "PASS 實測 www-data" in d and cli("doctor").returncode == 0)
    sh("systemctl", "stop", "charter-shield")
    ok("egress holds while daemon stopped", not tls(A))
    sh("nft", "delete", "table", "inet", "charter_shield_egress")
    sh("systemctl", "restart", "charter-shield-egress")
    ok("boot unit restores egress", not tls(A) and tls(B))
    start()
    sh("nft", "delete", "table", "inet", "charter_shield_egress")
    ok("doctor fails when rules missing", cli("doctor").returncode != 0)
    start()
    ok("daemon restart restores egress", not tls(A))
    ok("egress_off approved", gate("egress_off", "www-data") and tls(A))

    print("== fail modes ==")
    sh("systemctl", "stop", "charter-shield")
    r = {"nginx_open": code("198.51.100.80"), "nginx_closed": code("198.51.100.80", port=8091), "nginx_admin": code("198.51.100.80", "/admin/?authed=1"),
         "pam_open": s3("ok", src="198.51.100.80", user="lab15")["result"]}
    start(fail="closed")
    ok("doctor reports fail-closed", "PASS 掛勾為 fail-closed" in cli("doctor").stdout)
    sh("systemctl", "stop", "charter-shield")
    r["pam_closed"] = s3("ok", src="198.51.100.80", user="lab15")["result"]
    ok("fail-open / fail-closed behave", r["nginx_open"] == 200 and r["nginx_closed"] == 500 and r["nginx_admin"] == 500 and r["pam_open"] == "ok" and r["pam_closed"] == "fail", r)
    start()


if __name__ == "__main__":
    sys.exit(main())
