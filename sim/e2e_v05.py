#!/usr/bin/env python3
"""v0.5 硬體防線端對端測試。只在拋棄式 VM 內：ASHIELD_LAB=yes python3 sim/e2e_v05.py
會載入／卸載 msr 模組、修改 /etc/default/grub（結束時還原）、寫入並移除 modprobe.d 封鎖檔。"""
import json, os, subprocess, sys, time
if os.environ.get("ASHIELD_LAB") != "yes" or os.geteuid() != 0:
    sys.exit("只在拋棄式 VM 內以 root 執行，並設定 ASHIELD_LAB=yes")

res = []
def ok(name, cond, detail=""):
    res.append(bool(cond)); print(("PASS " if cond else "FAIL ") + name + (f"：{detail}" if detail else ""), flush=True)

def sh(*a, **kw):
    return subprocess.run(list(a), capture_output=True, text=True, **kw)

def cli(*a):
    return sh("charter-shield", *a)

def rows():
    out = []
    with open("/var/lib/charter-shield/log.jsonl") as f:
        for line in f:
            out.append(json.loads(line))
    return out

def since(n, event=None, rule=None):
    return [r for r in rows() if r["n"] > n and (event is None or r["event"] == event) and (rule is None or (r["event"] == "detection" and r["data"].get("rule") == rule))]

def last_n():
    r = rows(); return r[-1]["n"] if r else 0

def wait(fn, t=20):
    end = time.time() + t
    while time.time() < end:
        v = fn()
        if v:
            return v
        time.sleep(0.5)
    return fn()

def status():
    return json.loads(cli("status", "--json").stdout)

def pending(target=None):
    return [p for p in status()["pending"] if p["action"] == "review_hardware" and (target is None or p["target"] == target)]

def lights(s):
    return json.loads(cli("lights", s, "--json").stdout)

GRUB = "/etc/default/grub"
BL = "/etc/modprobe.d/charter-shield-msr.conf"
grub_orig = open(GRUB, "rb").read() if os.path.exists(GRUB) else None
bl_orig = open(BL, "rb").read() if os.path.exists(BL) else None

try:
    sh("modprobe", "-r", "msr")
    sh("systemctl", "restart", "charter-shield")
    wait(lambda: cli("status").returncode == 0, 30); time.sleep(2)
    s = status()
    ok("服務啟動且啟用硬體防線", any(x.startswith("hardware:") for x in s["sources"]), ", ".join(s["sources"]))
    base = [r for r in rows() if r["event"] == "hardware_baseline"]
    ok("啟動時寫入 hardware_baseline", bool(base), json.dumps(base[-1]["data"], ensure_ascii=False) if base else "")

    # doctor
    d = cli("doctor").stdout
    print(d)
    ok("doctor 回報 lockdown 狀態", "lockdown" in d)
    if bl_orig is None:
        ok("doctor 回報 msr 未封鎖", "msr 模組封鎖：未設定" in d)
    else:
        ok("doctor 回報 msr 已封鎖（測試前已套用 --harden）", "msr 模組封鎖：已設定" in d)
    ok("doctor 回報 EDAC 無法偵測", "無法偵測 Rowhammer" in d)
    ok("doctor 微碼不推測 Plundervolt", "Plundervolt" in d and ("無法判定" in d or "不適用" in d))
    ok("doctor 無 FAIL", "fail=0" in d, d.strip().splitlines()[-1])

    # harden
    h = cli("hardware", "--harden")
    ok("hardware --harden 寫入封鎖檔", h.returncode == 0 and os.path.exists(BL), h.stdout.strip().replace("\n", " | "))
    st = os.stat(BL) if os.path.exists(BL) else None
    ok("封鎖檔屬於 root 且他人不可寫", st and st.st_uid == 0 and not st.st_mode & 0o022, oct(st.st_mode & 0o777) if st else "")
    d = cli("hardware").stdout
    ok("hardware 顯示已封鎖", "msr 模組封鎖：已設定" in d, d.strip().replace("\n", " | "))
    m = sh("modprobe", "msr")
    loaded = "msr " in open("/proc/modules").read() or os.path.isdir("/sys/module/msr")
    ok("封鎖後 modprobe msr 不會載入", not loaded, f"modprobe rc={m.returncode} stderr={m.stderr.strip()[:120]}")
    time.sleep(7)
    os.remove(BL)

    # 載入 msr
    n0 = last_n()
    m = sh("modprobe", "msr")
    loaded = os.path.isdir("/sys/module/msr")
    ok("modprobe msr 載入成功（測試前提）", loaded, f"rc={m.returncode}")
    devs = sorted(os.listdir("/dev/cpu")) if os.path.isdir("/dev/cpu") else []
    print("MEASURE /dev/cpu:", devs)
    ev = wait(lambda: [r for r in since(n0, rule="hardware_tamper") if r["data"]["evidence"]["what"] == "msr_load"])
    ok("載入 msr 模組被偵測", bool(ev), json.dumps(ev[-1]["data"], ensure_ascii=False)[:400] if ev else "")
    p = wait(lambda: pending("msr"))
    ok("載入 msr 提出 review_hardware 審批", bool(p), json.dumps(p[0], ensure_ascii=False)[:300] if p else "")
    if ev:
        subj = ev[-1]["data"]["src"]
        print("MEASURE msr_load events:", [ (r["data"]["src"], r["data"]["evidence"]["detail"]) for r in since(n0, rule="hardware_tamper")])
        L = lights(subj)
        bit4 = [b for b in L["bits"] if b["bit"] == 4][0]
        ok("歸屬主體的位 4 不越界熄滅", not bit4["on"], f"{subj} V={L['v']} {L['binary']}")
    d = cli("doctor").stdout
    ok("doctor 回報 msr 已載入與裝置存在", "msr 模組目前已載入" in d and "/dev/cpu/*/msr：存在" in d,
       " | ".join(x for x in d.splitlines() if "msr" in x))

    # 開啟 /dev/cpu/0/msr（只開不讀寫）
    n1 = last_n()
    if os.path.exists("/dev/cpu/0/msr"):
        fd = os.open("/dev/cpu/0/msr", os.O_RDONLY); time.sleep(8); os.close(fd)   # 輪詢 /proc，需保持開啟數秒
        ev = wait(lambda: [r for r in since(n1, rule="hardware_tamper") if r["data"]["evidence"]["what"] == "msr_access"])
        ok("開啟 /dev/cpu/0/msr 被偵測", bool(ev), json.dumps(ev[-1]["data"], ensure_ascii=False)[:400] if ev else "")
        ok("開啟 MSR 裝置提出審批", bool(wait(lambda: pending("/dev/cpu/0/msr"))))
        if ev:
            ok("MSR 開啟事件記錄了程序", bool(ev[-1]["data"]["evidence"].get("pid")), f"pid={ev[-1]['data']['evidence'].get('pid')} lineage={ev[-1]['data']['evidence'].get('lineage')}")
    else:
        ok("開啟 /dev/cpu/0/msr 被偵測", False, "裝置不存在")

    # 修改開機設定
    n2 = last_n()
    with open(GRUB, "ab") as f:
        f.write(b"\n# charter-shield v0.5 lab test\n")
    ev = wait(lambda: [r for r in since(n2, rule="hardware_tamper") if r["data"]["evidence"]["what"] == "boot_write"])
    ok("修改 /etc/default/grub 被偵測", bool(ev), json.dumps(ev[-1]["data"], ensure_ascii=False)[:400] if ev else "")
    ok("修改開機設定提出審批", bool(wait(lambda: pending(GRUB))))

    # 審批：錯誤確認字串不執行，正確字串只記錄知悉
    p = pending(GRUB)
    if p:
        r = cli("approve", p[0]["id"], "--confirm", "wrong")
        ok("確認字串錯誤時視同拒絕、不執行", r.returncode != 0 and not pending(GRUB) and not [x for x in since(n2, "executed") if x["data"].get("action") == "review_hardware"], r.stdout.strip())
        time.sleep(62)      # 同一主體同一路徑 60 秒內只記一次
        with open(GRUB, "ab") as f:
            f.write(b"# charter-shield v0.5 lab test 2\n")
        p = wait(lambda: pending(GRUB))
        r = cli("approve", p[0]["id"], "--confirm", p[0]["phrase"]) if p else None
        ex = [x for x in since(n2, "executed") if x["data"].get("action") == "review_hardware"]
        ok("正確確認後記錄已知悉", r.returncode == 0 and ex and ex[-1]["data"].get("acknowledged"), r.stdout.strip())
        ok("批准後開機設定維持原樣（不自動還原）", b"charter-shield v0.5 lab test" in open(GRUB, "rb").read())
    p = pending("msr")
    if p:
        r = cli("deny", p[0]["id"])
        ok("拒絕審批只記錄", r.returncode == 0, r.stdout.strip())

    # grub.cfg
    if os.path.exists("/boot/grub/grub.cfg"):
        n3 = last_n()
        orig = open("/boot/grub/grub.cfg", "rb").read()
        try:
            with open("/boot/grub/grub.cfg", "ab") as f:
                f.write(b"\n# charter-shield v0.5 lab test\n")
            ev = wait(lambda: [r for r in since(n3, rule="hardware_tamper") if r["data"]["evidence"]["what"] == "boot_write"])
            ok("修改 /boot/grub/grub.cfg 被偵測", bool(ev), json.dumps(ev[-1]["data"]["evidence"], ensure_ascii=False)[:300] if ev else "")
        finally:
            with open("/boot/grub/grub.cfg", "wb") as f:
                f.write(orig)
        time.sleep(7)

    v = cli("verify-log")
    ok("HMAC 紀錄鏈完整", v.returncode == 0, v.stdout.strip())
finally:
    if grub_orig is not None:
        with open(GRUB, "wb") as f:
            f.write(grub_orig)
    if bl_orig is None:
        if os.path.exists(BL):
            os.remove(BL)
    else:
        with open(BL, "wb") as f:
            f.write(bl_orig)
        os.chmod(BL, 0o644)
    sh("modprobe", "-r", "msr")
    time.sleep(7)

print(f"E2E v0.5 {sum(res)}/{len(res)}")
