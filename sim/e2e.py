#!/usr/bin/env python3
"""在測試 VM 內跑端對端測試。用法：ASHIELD_LAB=yes python3 sim/e2e.py"""
import json, os, shutil, signal, subprocess, sys, tempfile, time
import urllib.request
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
SIM = str(ROOT / "sim/simulate.py")
CONF = "/etc/charter-shield/config.json"
res = {"pass": 0, "fail": 0}


def sh(*c, check=False, inp=None):
    p = subprocess.run(c, capture_output=True, text=True, input=inp)
    if check and p.returncode:
        print(p.stdout, p.stderr); raise SystemExit(f"failed: {c}")
    return p


def cli(*c): return sh("charter-shield", *c)
def st(): return json.loads(cli("status", "--json").stdout)
def sim(w, *a):
    pre = [] if w.startswith("host-") else ["ip", "netns", "exec", "ashield-sim"]
    return json.loads(sh(*pre, "python3", SIM, w, *map(str, a), check=True).stdout)
def rows(): return [json.loads(l) for l in open("/var/lib/charter-shield/log.jsonl")]
def mark(): return len(rows())
def since(m, ev=None): return [r for r in rows()[m:] if not ev or r["event"] == ev]
def dets(m, rule, src=None): return [r for r in since(m, "detection") if r["data"]["rule"] == rule and (src is None or r["data"]["src"] == src)]
def wait(fn, t=10):
    end = time.time() + t
    while time.time() < end:
        v = fn()
        if v: return v
        time.sleep(0.3)
    return fn()
def ok(name, cond, info=""):
    res["pass" if cond else "fail"] += 1
    print(f"{'PASS' if cond else 'FAIL'} {name} {json.dumps(info, ensure_ascii=False) if info != '' else ''}", flush=True)
def note(name, info): print(f"MEASURE {name} {json.dumps(info, ensure_ascii=False)}", flush=True)
def app(p): return urllib.request.urlopen("http://127.0.0.1:8082" + p).read().decode()
def reach(ip): return sim("ping", "--src", ip)["reachable"]
def pend(action, target=None):
    return next((p for p in st()["pending"] if p["action"] == action and (target is None or p["target"].split("@")[0] == str(target) or str(target) in p.get("targets", []))), None)
def approve(p): return cli("approve", p["id"], "--confirm", p["phrase"])
def clear():
    for p in st()["pending"]: cli("deny", p["id"])
def alive(pid):
    try: return open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split()[0] != "Z"
    except OSError: return False


def start(mode):
    sh("systemctl", "stop", "charter-shield")
    cfg = {"mode": mode, "admin_allowlist": ["10.0.2.2", "192.0.2.50"], "protected_accounts": ["root"],
           "sources": {"web_logs": ["/run/ashield-lab/access.log"], "login_hook_files": ["/run/ashield-lab/hook.jsonl"],
                       "login_hook_group": "www-data", "capture_interfaces": ["ash0"]},
           "host": {"web_roots": ["/srv/ashield-lab/www"]}, "rules": {"webshell_file": {"rescan_seconds": 2}}}
    with open(CONF, "w") as f: json.dump(cfg, f)
    os.chmod(CONF, 0o600)
    sh("systemctl", "start", "charter-shield", check=True)
    if not wait(lambda: cli("status").returncode == 0, 30):
        print(sh("journalctl", "-u", "charter-shield", "-n", "30", "--no-pager").stdout); raise SystemExit(1)
    time.sleep(2)


def main():
    if os.path.exists("/run/ashield-lab/marker"):
        sh("bash", str(ROOT / "sim/lab.sh"), "down"); time.sleep(1)
    sh("systemctl", "stop", "charter-shield")
    for d in ("/etc/charter-shield", "/var/lib/charter-shield"):   # 舊的一輪移到旁邊保存，不刪除
        if os.path.exists(d):
            os.rename(d, f"{d}.old-{int(time.time())}")
    sh("bash", str(ROOT / "sim/lab.sh"), "up", check=True)
    other = sh("nft", "list", "table", "inet", "aigate_egress").stdout
    p = sh("bash", str(ROOT / "install.sh"), "install", "--allow", "10.0.2.2")
    print(p.stdout, p.stderr)
    ok("install", p.returncode == 0)
    ok("simulator refuses outside namespace", sh("python3", SIM, "scan").returncode != 0)

    print("== monitor mode ==")
    start("monitor")
    ip, m = "198.51.100.100", mark()
    r = sim("spray", "--src", ip, "--n", 8)
    ok("monitor: detected, not blocked", wait(lambda: dets(m, "spray_single", ip)) and r["delivered"] == 8 and reach(ip), r)
    ok("monitor: recorded as monitor", any(x["data"]["mode"] == "monitor" for x in since(m, "executed")))

    print("== enforce mode ==")
    start("enforce")
    print(cli("doctor").stdout)
    ok("doctor", cli("doctor").returncode == 0)
    note("sources", st()["sources"])
    if not reach("198.51.100.150"):
        raise SystemExit("failed: lab network down")

    def case(name, w, ip, rule, *a):
        m = mark(); app("/reset")
        r = sim(w, "--src", ip, *a)
        d = wait(lambda: dets(m, rule, ip))
        ok(name, d and not reach(ip), r)
        return r

    case("ARTEX user agent blocked", "ua", "198.51.100.160", "agent_signature", "--n", 6, "--gap", 0.3)
    case("ARTEX placeholder path blocked", "placeholder", "198.51.100.161", "agent_signature", "--n", 6, "--gap", 0.3)
    case("sensitive files blocked", "sensitive", "198.51.100.162", "web_probe", "--n", 8, "--gap", 0.3)
    case("web spray blocked", "spray", "198.51.100.101", "spray_single", "--n", 40, "--gap", 0.2)
    case("brute force blocked before lockout", "brute", "198.51.100.102", "lockout_guard", "--n", 20, "--gap", 0.3)
    s = json.loads(app("/stats")); ok("account not locked (lockout=5)", s["locked"] == 0, s)
    left = st()["bans"].get("198.51.100.102", 0) - time.time()
    ok("three typos only get a short hold", 0 < left <= 120, {"seconds_left": int(left)})
    case("ssh spray blocked", "ssh-spray", "198.51.100.103", "spray_single", "--n", 12, "--gap", 0.5)
    case("ssh brute force blocked", "ssh-brute", "198.51.100.104", "lockout_guard", "--n", 10, "--gap", 0.5)
    m = mark(); app("/reset")
    r_ps = sim("scan", "--src", "198.51.100.105", "--n", 60, "--gap", 0.05)
    ok("port scan rate-limited (no ban on unconfirmed SYN)", wait(lambda: dets(m, "portscan", "198.51.100.105")) and "198.51.100.105" in st()["rate_limited"] and "198.51.100.105" not in st()["bans"], r_ps)
    case("404 burst blocked", "dirscan", "198.51.100.106", "web_404", "--n", 80, "--gap", 0.1)
    case("probe paths blocked", "probe", "198.51.100.107", "web_probe", "--n", 12, "--gap", 0.3)
    m = mark()
    with open("/run/ashield-lab/hook.jsonl", "a") as f:
        for i in range(5): f.write(json.dumps({"ip": "198.51.100.140", "user": f"f{i}", "success": False}) + "\n")
    ok("file-based login hook", wait(lambda: dets(m, "spray_single", "198.51.100.140")))
    ok("nft timeout present", "198.51.100.101 timeout" in sh("nft", "list", "set", "inet", "charter_shield", "ban4").stdout)

    # 不相關的正常來源與白名單
    ok("bystander unaffected", reach("198.51.100.150"))
    m = mark(); r = sim("scan", "--src", "192.0.2.50", "--n", 30, "--gap", 0.01); time.sleep(1)
    ok("allowlisted admin never banned", not since(m, "detection") and reach("192.0.2.50"), r)
    ok("manual ban of admin refused", cli("request", "perm_ban", "10.0.2.2").returncode != 0)
    ok("subnet covering admin refused", cli("request", "block_subnet", "10.0.2.0/24").returncode != 0)
    ok("locking root refused", cli("request", "lock_account", "root").returncode != 0)

    ok("unban restores access", cli("unban", "198.51.100.105").returncode == 0 and reach("198.51.100.105"))

    # 節奏
    m = mark(); ip = "198.51.100.108"
    sim("burst", "--src", ip, "--n", 150, "--gap", 0)
    d = wait(lambda: dets(m, "tempo_fast", ip))
    ok("tempo_fast detected (heuristic)", d and d[0]["data"].get("heuristic"))
    base = sim("parallel", "--src", "198.51.100.150", "--n", 40)
    note("parallel connections without limit", base)
    r = sim("parallel", "--src", ip, "--n", 40)
    ok("rate limit drops excess connections", ip in st()["rate_limited"] and r["delivered"] < 40 and r["delivered"] < base["delivered"], r)
    m = mark(); ip = "198.51.100.109"
    sim("burst", "--src", ip, "--n", 40, "--gap", 0.4)
    ok("tempo_regular detected, log only", wait(lambda: dets(m, "tempo_regular", ip)) and ip not in st()["bans"] and ip not in st()["rate_limited"])
    m = mark(); sim("human", "--src", "198.51.100.110", "--n", 35); time.sleep(1)
    ok("irregular human-like traffic not flagged", not since(m, "detection"))

    # 同步掛勾
    start("enforce"); m = mark(); app("/reset")
    r = sim("spray", "--sync", "--src", "198.51.100.170", "--n", 200, "--gap", 0, "--tag", "s1")
    ok("sync: unpaced spray stopped at threshold", r["delivered"] == 5, r)
    app("/reset")
    r = sim("brute", "--sync", "--src", "198.51.100.171", "--n", 50, "--gap", 0, "--tag", "s2")
    s = json.loads(app("/stats"))
    ok("sync: unpaced brute stopped, account safe, site still reachable", s["locked"] == 0 and r["delivered"] == 3 and reach("198.51.100.171"), {**r, **s})
    app("/reset")
    r = sim("focus", "--sync", "--n", 20, "--gap", 0)
    s = json.loads(app("/stats"))
    ok("sync: botnet on one account limited by account guard", dets(m, "account_guard") and s["locked"] == 0, s)
    cli("unban", "focus")

    # 分散式
    clear(); start("enforce"); app("/reset")
    m = mark()
    r = sim("dspray", "--src", "203.0.113.1", "--sources", 5, "--n", 60, "--gap", 0.1)
    ok("distributed spray detected and sources banned", dets(m, "spray_distributed") and r["blocked_sources"] == 5, r)
    p = pend("block_subnet", "203.0.113.0/24")
    ok("subnet block proposed, not executed", p and reach("203.0.113.200"))
    if p:
        ok("wrong confirm string denied", cli("approve", p["id"], "--confirm", p["phrase"] + "x").returncode != 0 and reach("203.0.113.200"))
    rid = cli("request", "block_subnet", "203.0.113.0/24").stdout.strip()
    p = pend("block_subnet")
    out = sh("charter-shield", "approve", rid, inp=p["phrase"] + "\n")
    ok("interactive approve blocks subnet", out.returncode == 0 and not reach("203.0.113.200"), out.stdout.strip()[-60:])
    start("enforce")
    ok("approved block survives restart", not reach("203.0.113.200"))
    ok("unban subnet", cli("unban", "203.0.113.0/24").returncode == 0 and reach("203.0.113.200"))

    # 永久封鎖
    cli("request", "perm_ban", "198.51.100.120"); p = pend("perm_ban")
    ok("deny leaves host reachable", cli("deny", p["id"]).returncode == 0 and reach("198.51.100.120"))
    cli("request", "perm_ban", "198.51.100.120"); p = pend("perm_ban")
    ok("approved perm ban works", approve(p).returncode == 0 and not reach("198.51.100.120"))
    cli("unban", "198.51.100.120")

    # 攻擊後登入成功 → 鎖帳號
    m = mark()
    sim("ssh-brute", "--src", "198.51.100.121", "--n", 3, "--gap", 0.5); time.sleep(2)
    r = sim("ssh-ok", "--src", "198.51.100.122")
    p = wait(lambda: pend("lock_account", "labuser1"))
    ok("success after attack proposes lock", p and dets(m, "success_after_attack"), r)
    if p:
        ok("approved lock applied", approve(p).returncode == 0 and sh("getent", "shadow", "labuser1").stdout.split(":")[7] == "1")
        ok("unlock restores", cli("unban", "labuser1").returncode == 0 and sh("getent", "shadow", "labuser1").stdout.split(":")[7] == "")
    clear()

    # 主機端
    m = mark(); pid = sim("host-shell")["pid"]
    p = wait(lambda: pend("kill_process", pid))
    ok("www-data shell detected, not killed", p and dets(m, "web_spawn") and alive(pid))
    if p:
        ok("approved kill works", approve(p).returncode == 0 and wait(lambda: not alive(pid), 5))
    clear()
    for w in ("host-tunnel", "host-sshr"):
        m = mark(); pid = sim(w)["pid"]
        p = wait(lambda: pend("kill_process", pid))
        ok(f"{w} detected", p and dets(m, "tunnel"))
        if p: approve(p)
        elif alive(pid): os.kill(pid, signal.SIGKILL)
    m = mark(); sim("host-child")
    d = wait(lambda: dets(m, "web_spawn"))
    ok("child shell of web server under another account", d and d[0]["data"].get("source"), d[0]["data"].get("source") if d else "")
    sh("pkill", "-u", "labuser2")
    m = mark(); pid = sim("host-stdio")["pid"]
    ok("shell with stdio on TCP detected", wait(lambda: dets(m, "reverse_shell")))
    sh("pkill", "-u", "labuser3")
    m = mark(); pid = sim("host-renamed")["pid"]
    ok("renamed frp client detected", wait(lambda: dets(m, "tunnel")))
    if alive(pid): os.kill(pid, signal.SIGKILL)
    clear()
    m = mark(); sim("host-out")
    ok("www-data outbound detected", wait(lambda: dets(m, "web_outbound")))
    p = pend("cut_egress", "www-data")
    if p:
        approve(p)
        ok("approved egress cut blocks outbound", not sim("host-canconnect")["connected"])
        ok("inbound web still served during cut", reach("198.51.100.150"))
        ok("egress restored", cli("unban", "www-data").returncode == 0 and sim("host-canconnect")["connected"])
    else:
        ok("egress cut proposed", False)
    if os.path.exists("/srv/ashield-lab/www/up/fake.php"):
        os.rename("/srv/ashield-lab/www/up/fake.php", f"/srv/ashield-lab/fake-{time.time()}.txt"); time.sleep(3)
    m = mark(); sim("host-file")
    ok("new script in web root detected", wait(lambda: dets(m, "webshell_file")))
    clear()
    ok("non-root cannot use control socket", sh("setpriv", "--reuid=www-data", "--regid=www-data", "--clear-groups", "charter-shield", "status").returncode != 0)

    print("== limits (measured, not pass/fail) ==")
    start("enforce"); app("/reset")
    for b in list(st()["bans"]): cli("unban", b)
    m = mark()
    r = sim("dspray", "--sources", 200, "--n", 200, "--gap", 0.02, "--spread")
    time.sleep(2)
    note("botnet: 200 sources x 1 attempt", {**r, "campaign_detected": bool(dets(m, "spray_distributed")),
         "auto_bans": len(since(m, "executed")), "subnet_proposals": len(since(m, "requested"))})
    clear(); start("enforce"); app("/reset"); m = mark()
    r = sim("dspray", "--sync", "--sources", 100, "--n", 50, "--rounds", 6, "--gap", 0, "--spread", "--tag", "bot")
    note("sync botnet: 100 sources, 50 accounts x 6 rounds", {**r, **json.loads(app("/stats"))})
    clear(); start("enforce"); app("/reset"); m = mark()
    r = sim("spray", "--src", "198.51.100.130", "--n", 200, "--gap", 0, "--tag", "u1")
    note("unthrottled spray overshoot", r)
    app("/reset"); r = sim("brute", "--src", "198.51.100.131", "--n", 50, "--gap", 0, "--tag", "u2")
    note("unthrottled brute overshoot", {**r, **json.loads(app("/stats"))})
    m = mark(); sim("host-short", "--n", 20, "--gap", 0.2); time.sleep(2)
    note("short-lived 'sh -c true' as www-data detected", {"ran": 20, "detected": len(dets(m, "web_spawn"))})
    clear()

    print("== integrity ==")
    v = cli("verify-log"); print(v.stdout); ok("verify-log", v.returncode == 0)
    tmp = tempfile.mkdtemp()
    for f in ("key", "log.jsonl", "anchor"): shutil.copy(f"/var/lib/charter-shield/{f}", tmp)
    t = Path(tmp, "log.jsonl").read_text(); Path(tmp, "log.jsonl").write_text(t.replace("spray_single", "spray_singlX", 1))
    ok("tampered log rejected", cli("verify-log", "--dir", tmp).returncode != 0)
    doc = Path("/opt/charter-shield/CONSTITUTION.md"); orig = doc.read_bytes()
    doc.write_bytes(orig + b"\n"); sh("systemctl", "restart", "charter-shield")
    wait(lambda: cli("status").returncode == 0, 30)
    ok("tampered constitution -> monitor + doctor fail", st()["mode"] == "monitor" and cli("doctor").returncode != 0)
    doc.write_bytes(orig); start("enforce")
    ok("restored", st()["mode"] == "enforce")
    if other:
        ok("Messiahs aigate_egress untouched", sh("nft", "list", "table", "inet", "aigate_egress").stdout == other)
    print(cli("verify-log").stdout.strip())
    print(f"E2E SUMMARY pass={res['pass']} fail={res['fail']}")
    return 1 if res["fail"] else 0


if __name__ == "__main__":
    sys.exit(main())
