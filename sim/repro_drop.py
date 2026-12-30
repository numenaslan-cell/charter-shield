#!/usr/bin/env python3
"""重現：SSH 連線建立後來源被封鎖，封包遭丟棄。需要 lab.sh 與 lab3.sh 已啟動，且只在測試 VM 內執行。"""
import json, os, subprocess, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from e2e import sh, cli, st, mark, since, wait
ip = "198.51.100.21"
here = os.path.dirname(os.path.abspath(__file__))
assert os.environ.get("ASHIELD_LAB") == "yes"
open("/run/ashield-lab/pamcount", "w").close()
c = json.load(open("/etc/charter-shield/config.json")); c["sources"]["login_hook_files"] = ["/run/ashield-lab/hook.jsonl"]
json.dump(c, open("/etc/charter-shield/config.json", "w")); sh("systemctl", "restart", "charter-shield")
wait(lambda: cli("status").returncode == 0, 30); time.sleep(2)
m = mark()
def drop(): return [l.strip() for l in sh("nft", "list", "chain", "inet", "charter_shield", "input").stdout.splitlines() if "@ban4" in l]
print("drop counter before:", drop())
t = time.time()
p = subprocess.Popen(["ip", "netns", "exec", "ashield-sim", "python3", here + "/sim3.py", "brute", "--src", ip, "--port", "2223", "--user", "lab29", "--n", "1"], stdout=subprocess.PIPE, text=True)
end = time.time() + 20
while ip + ":" not in sh("ss", "-Htn", "state", "established").stdout:
    assert time.time() < end, "no connection"
    time.sleep(0.05)
# 在 sshd 回覆失敗之前，用同一個來源觸發噴灑規則
with open("/run/ashield-lab/hook.jsonl", "a") as f:
    for i in range(5): f.write(json.dumps({"ip": ip, "user": f"r{i}", "success": False}) + "\n")
assert wait(lambda: ip in st()["bans"]), "not banned"
print(sh("nft", "list", "set", "inet", "charter_shield", "ban4").stdout)
print("simulator:", p.communicate()[0].strip(), "after", round(time.time() - t, 1), "s")
print("drop counter after:", drop())
print("pam count:", open("/run/ashield-lab/pamcount").read().splitlines())
print("hook processes:", sh("pgrep", "-af", "charter-shield-pam").stdout.strip() or "none")
for r in since(m): print(json.dumps(r, ensure_ascii=False))
cli("unban", ip); cli("waive", ip, "all", "--reason", "lab")
