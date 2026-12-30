#!/usr/bin/env python3
"""v0.5 重開機後的硬體防線實測。只在拋棄式 VM 內：
重開機前：ASHIELD_LAB=yes python3 sim/e2e_v05_reboot.py --before
重開機後：ASHIELD_LAB=yes python3 sim/e2e_v05_reboot.py
前提：已執行 charter-shield hardware --harden --lockdown 並重開機。
會用 insmod 繞過 modprobe 封鎖載入 msr，再嘗試把讀到的同一個值寫回 MSR（lockdown 應拒絕），結束時卸載。"""
import errno, glob, json, os, struct, subprocess, sys, time
if os.environ.get("ASHIELD_LAB") != "yes" or os.geteuid() != 0:
    sys.exit("只在拋棄式 VM 內以 root 執行，並設定 ASHIELD_LAB=yes")

BOOT = "/root/boot5"
res = []
def ok(name, cond, detail=""):
    res.append(bool(cond)); print(("PASS " if cond else "FAIL ") + name + (f"：{detail}" if detail else ""), flush=True)

def sh(*a):
    return subprocess.run(list(a), capture_output=True, text=True)

def cli(*a):
    return sh("charter-shield", *a)

def boot_id():
    return open("/proc/sys/kernel/random/boot_id").read().strip()

if "--before" in sys.argv:
    open(BOOT, "w").write(boot_id())
    print("recorded boot id"); sys.exit(0)

def rows():
    with open("/var/lib/charter-shield/log.jsonl") as f:
        return [json.loads(l) for l in f]

def wait(fn, t=20):
    end = time.time() + t
    while time.time() < end:
        v = fn()
        if v:
            return v
        time.sleep(0.5)
    return fn()

ok("really rebooted", os.path.exists(BOOT) and open(BOOT).read().strip() != boot_id())
cmd = open("/proc/cmdline").read()
ok("開機參數含 lockdown=integrity", "lockdown=integrity" in cmd, cmd.strip()[-60:])
lk = open("/sys/kernel/security/lockdown").read().strip()
ok("核心 lockdown 為 integrity", "[integrity]" in lk, lk)
ok("charter-shield 服務開機後執行中", wait(lambda: cli("status").returncode == 0, 60))
time.sleep(2)
n0 = rows()[-1]["n"]
m = sh("modprobe", "msr")
ok("modprobe msr 被封鎖檔拒絕", m.returncode != 0 and not os.path.isdir("/sys/module/msr"), m.stderr.strip()[:160])

rel = os.uname().release
ko = (glob.glob(f"/lib/modules/{rel}/kernel/arch/x86/kernel/msr.ko*") or [None])[0]
ok("找到 msr.ko（測試前提）", bool(ko), str(ko))
if ko and ko.endswith((".xz", ".zst")):
    i = sh("modprobe", "--ignore-install", "msr")       # 跳過 install /bin/false，等同 insmod
else:
    i = sh("insmod", ko) if ko else None
loaded = os.path.isdir("/sys/module/msr")
ok("繞過封鎖檔強行載入 msr（測試 lockdown 這一層）", loaded, (i.stderr.strip()[:160] if i else ""))
if loaded:
    ev = wait(lambda: [r for r in rows() if r["n"] > n0 and r["event"] == "detection" and r["data"].get("rule") == "hardware_tamper"
                       and r["data"]["evidence"]["what"] == "msr_load"])
    ok("強行載入 msr 被偵測並提出審批", bool(ev), json.dumps(ev[-1]["data"]["evidence"], ensure_ascii=False)[:200] if ev else "")
    dev = "/dev/cpu/0/msr"
    ok("/dev/cpu/0/msr 出現", wait(lambda: os.path.exists(dev), 5))
    reg = 0xC0000103                     # TSC_AUX：讀出原值再寫回同一個值，不改變狀態
    fd = os.open(dev, os.O_RDWR)
    try:
        try:
            val = os.pread(fd, 8, reg); rd = f"read 0x{reg:x}=0x{struct.unpack('<Q', val)[0]:x}"
        except OSError as e:
            reg, val, rd = 0x0, b"\0" * 8, f"read failed ({e.strerror})；改用無效暫存器 0x0"
        try:
            os.pwrite(fd, val, reg); werr = None
        except OSError as e:
            werr = e.errno
    finally:
        os.close(fd)
    ok("lockdown 拒絕寫入 MSR（EPERM）", werr == errno.EPERM, f"{rd}；write errno={werr} {errno.errorcode.get(werr, '') if werr else '寫入成功'}")
    sh("rmmod", "msr")
    ok("卸載 msr", wait(lambda: not os.path.isdir("/sys/module/msr"), 5))
d = cli("doctor")
print(d.stdout)
ok("doctor 開機後無 FAIL", d.returncode == 0 and "fail=0" in d.stdout, d.stdout.strip().splitlines()[-1])
v = cli("verify-log")
ok("HMAC 紀錄鏈完整", v.returncode == 0, v.stdout.strip()[:120])
print(f"REBOOT v0.5 {sum(res)}/{len(res)}")
sys.exit(0 if all(res) else 1)
