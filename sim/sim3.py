#!/usr/bin/env python3
"""v0.3 無害模擬器，限制同 simulate.py。"""
import argparse, http.client, json, os, subprocess, sys, time
from concurrent.futures import ThreadPoolExecutor
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from simulate import TARGET, guard


TIMEOUTS = []


def ssh(src, user, port, pw="wrong-guess", cmd=()):
    env = dict(os.environ, SSH_ASKPASS="/srv/ashield-lab/askpass", SSH_ASKPASS_REQUIRE="force", LAB_PW=pw)
    try:
        p = subprocess.run(["ssh", "-b", src, "-p", str(port), "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
                        "-o", "PubkeyAuthentication=no", "-o", "PreferredAuthentications=password", "-o", "NumberOfPasswordPrompts=1",
                        "-o", "ConnectTimeout=3", f"{user}@{TARGET}", *cmd], env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=400 if cmd else 20)
    except subprocess.TimeoutExpired:
        TIMEOUTS.append(user)      # 連線中途被封鎖丟棄封包，視同被擋
        return None
    e = p.stderr + p.stdout
    if "Permission denied" in e: return "fail"
    if "This account is currently not available" in e or p.returncode == 0: return "ok"
    return None


def get(src, path, port=8090, key=None):
    t = time.time()
    try:
        c = http.client.HTTPConnection(TARGET, port, timeout=15, source_address=(src, 0))
        c.request("GET", path, headers={"User-Agent": "ashield-sim", **({"X-Api-Key": key} if key else {})})
        r = c.getresponse(); b = r.read().decode(errors="replace"); c.close()
        return {"status": r.status, "body": b, "seconds": round(time.time() - t, 2)}
    except OSError:
        return {"status": None, "body": "", "seconds": round(time.time() - t, 2)}


ap = argparse.ArgumentParser()
ap.add_argument("what"); ap.add_argument("--src", default="198.51.100.10"); ap.add_argument("--port", type=int, default=2224)
ap.add_argument("--n", type=int, default=10); ap.add_argument("--user", default="lab10"); ap.add_argument("--path", default="/")
ap.add_argument("--key"); ap.add_argument("--base", default="203.0.113"); ap.add_argument("--par", type=int, default=1)
a = ap.parse_args(); guard()
PW = "Lab-Only-Pass-1"
if a.what == "get": r = get(a.src, a.path, a.port, a.key)
elif a.what == "ok": r = {"result": ssh(a.src, a.user, a.port, PW)}
elif a.what == "stay": r = {"result": ssh(a.src, a.user, a.port, PW, ("x",))}
elif a.what in ("spray", "brute"):
    out = []
    for i in range(a.n):
        x = ssh(a.src, f"lab{10 + i % 20}" if a.what == "spray" else a.user, a.port)
        out.append(x)
        if x is None: break
    r = {"tried": len(out), "answered": sum(1 for x in out if x), "midstream_timeouts": len(TIMEOUTS)}
elif a.what == "focus":
    jobs = [(f"{a.base}.{100 + i}", a.user) for i in range(a.n)]
elif a.what == "botnet":
    jobs = [(f"{a.base}.{100 + (k % 60)}", f"lab{10 + k % 20}") for k in range(a.n)]
if a.what in ("focus", "botnet"):
    with ThreadPoolExecutor(a.par) as ex:
        out = list(ex.map(lambda j: ssh(j[0], j[1], a.port), jobs))
    r = {"tried": len(out), "answered": sum(1 for x in out if x)}
print(json.dumps(r))
