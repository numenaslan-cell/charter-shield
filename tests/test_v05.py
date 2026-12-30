"""v0.5 硬體防線的單元測試。用暫存目錄模擬 sysfs，不碰真實硬體。"""
import os, shutil, tempfile, time, unittest
from pathlib import Path
HERE = Path(__file__).resolve().parent
import sys
sys.path.insert(0, str(HERE.parent)); sys.path.insert(0, str(HERE))
import test_v03 as T
from charter_shield import cli, config, hardware as H
from charter_shield.daemon import Daemon


def put(root, path, text):
    p = Path(root + path); p.parent.mkdir(parents=True, exist_ok=True); p.write_text(text)


class HW(unittest.TestCase):
    setUp, tearDown, gate, daemon, pend, ok = T.V3.setUp, T.V3.tearDown, T.V3.gate, T.V3.daemon, T.V3.pend, T.V3.ok

    def setUp(self):
        T.V3.setUp(self)
        self.r = tempfile.mkdtemp()

    def tearDown(self):
        T.V3.tearDown(self); shutil.rmtree(self.r)

    def doc(self, root=""):
        out = []
        cli.hardware_doctor(lambda l, m: out.append((l, m)), root)
        return out

    # 1 電壓介面
    def test_lockdown(self):
        self.assertEqual(H.lockdown(self.r)[0], "unknown")
        put(self.r, "/sys/kernel/security/lockdown", "none [integrity] confidentiality\n")
        self.assertEqual(H.lockdown(self.r)[0], "locked")
        put(self.r, "/sys/kernel/security/lockdown", "[none] integrity confidentiality\n")
        self.assertEqual(H.lockdown(self.r)[0], "none")
        put(self.r, "/sys/kernel/security/lockdown", "garbage")
        self.assertEqual(H.lockdown(self.r)[0], "unknown")

    def test_blacklist_and_harden(self):
        self.assertEqual(H.msr_blacklisted(self.r), (False, ""))
        put(self.r, "/etc/modprobe.d/x.conf", "# blacklist msr\nblacklist msrx\n")
        self.assertFalse(H.msr_blacklisted(self.r)[0])
        f = self.r + "/etc/modprobe.d/cs.conf"
        self.assertTrue(H.harden(f)[0])
        self.assertEqual(H.msr_blacklisted(self.r), (True, "/etc/modprobe.d/cs.conf"))
        self.assertTrue(H.harden(f)[0])                      # 重複執行不改變
        Path(f).write_text("other\n")
        self.assertFalse(H.harden(f)[0])                     # 不覆蓋別人的內容
        self.assertEqual(Path(f).read_text(), "other\n")
        link = self.r + "/link.conf"; os.symlink(self.r + "/victim", link)
        self.assertFalse(H.harden(link)[0]); self.assertFalse(os.path.exists(self.r + "/victim"))
        put(self.r, "/lib/modprobe.d/y.conf", "install msr /bin/true\n")
        self.assertTrue(H.msr_blacklisted(self.r)[0])

    def test_msr_loaded_builtin(self):
        self.assertIsNone(H.msr_loaded(self.r))
        put(self.r, "/proc/modules", "msr 16384 0 - Live 0x0\n")
        self.assertTrue(H.msr_loaded(self.r))
        put(self.r, "/proc/modules", "nf_tables 1 0 - Live 0x0\n")
        self.assertFalse(H.msr_loaded(self.r))
        os.makedirs(self.r + "/sys/module/msr")
        self.assertTrue(H.msr_loaded(self.r)); self.assertTrue(H.msr_builtin(self.r))

    # 2 微碼
    def test_microcode_vm_unknown(self):
        put(self.r, "/proc/cpuinfo", "vendor_id\t: GenuineIntel\nmodel name\t: X\nmicrocode\t: 0xf0\nflags\t\t: fpu hypervisor\n")
        m = H.microcode(self.r)
        self.assertEqual((m["vendor"], m["revision"], m["virtual"], m["plundervolt"]), ("GenuineIntel", "0xf0", True, "unknown"))

    def test_microcode_bare_metal_never_claims_applied(self):
        put(self.r, "/proc/cpuinfo", "vendor_id\t: GenuineIntel\nmicrocode\t: 0xf0\nflags\t\t: fpu\n")
        self.assertEqual(H.microcode(self.r)["plundervolt"], "unknown")
        put(self.r, "/proc/cpuinfo", "vendor_id\t: AuthenticAMD\nflags\t\t: fpu\n")
        m = H.microcode(self.r)
        self.assertEqual(m["plundervolt"], "not_applicable"); self.assertIsNone(m["revision"])
        os.remove(self.r + "/proc/cpuinfo")
        self.assertEqual(H.microcode(self.r)["plundervolt"], "unknown")
        for root in (self.r, ""):
            self.assertNotIn("applied", [H.microcode(root)["plundervolt"]])

    def test_microcode_dmi_virtual(self):
        put(self.r, "/proc/cpuinfo", "vendor_id\t: GenuineIntel\nmicrocode\t: 0x1\nflags\t\t: fpu\n")
        put(self.r, "/sys/class/dmi/id/sys_vendor", "QEMU\n")
        self.assertTrue(H.microcode(self.r)["virtual"])

    # 3 EDAC
    def test_edac(self):
        self.assertEqual(H.edac(self.r), (False, None, {}))
        os.makedirs(self.r + "/sys/devices/system/edac/mc")
        self.assertFalse(H.edac(self.r)[0])
        put(self.r, "/sys/devices/system/edac/mc/mc0/ce_count", "3\n")
        put(self.r, "/sys/devices/system/edac/mc/mc1/ce_count", "4\n")
        self.assertEqual(H.edac(self.r), (True, 7, {"mc0": 3, "mc1": 4}))
        out = self.doc(self.r)
        self.assertTrue(any("EDAC" in m and "合計 7" in m for _, m in out))

    def test_edac_doctor_cannot_detect(self):
        self.assertTrue(any(l == "WARN" and "無法偵測" in m for l, m in self.doc(self.r)))

    def test_spike(self):
        s = H.Spike(300, 8)
        self.assertIsNone(s.update(0, 0))
        self.assertIsNone(s.update(10, 7))
        self.assertEqual(s.update(20, 8), 8)
        self.assertIsNone(s.update(30, 20))          # 同一期間只報一次
        self.assertIsNone(s.update(400, 21))         # 舊樣本已超出期間
        self.assertIsNone(s.update(410, 0))          # 計數器重設
        self.assertIsNone(s.update(1000, 7))         # 緩慢增加不算暴增

    # 4 異動
    def test_boot_snapshot(self):
        put(self.r, "/etc/default/grub", "A\n")
        put(self.r, "/etc/default/grub.d/x.cfg", "B\n")
        a = H.boot_snapshot(H.BOOT_FILES, self.r)
        self.assertIsNone(a["/boot/grub/grub.cfg"])
        put(self.r, "/etc/default/grub", "C\n")
        put(self.r, "/boot/grub/grub.cfg", "new\n")
        b = H.boot_snapshot(H.BOOT_FILES, self.r)
        self.assertEqual(H.boot_changes(a, b), ["/boot/grub/grub.cfg", "/etc/default/grub"])
        os.remove(self.r + "/etc/default/grub"); os.symlink("/etc/hostname", self.r + "/etc/default/grub")
        self.assertEqual(H.boot_snapshot(H.BOOT_FILES, self.r)["/etc/default/grub"], "not-regular")

    def test_msr_command(self):
        self.assertTrue(H.msr_command(["modprobe", "msr"]))
        self.assertTrue(H.msr_command(["/sbin/insmod", "/lib/modules/x/kernel/arch/x86/kernel/msr.ko"]))
        self.assertTrue(H.msr_command(["modprobe", "-v", "msr"]))
        self.assertFalse(H.msr_command(["modprobe", "msrfoo"]))
        self.assertFalse(H.msr_command(["ls", "msr"]))
        self.assertFalse(H.msr_command([]))
        self.assertFalse(H.msr_command(["modprobe", "-r", "msr"]))
        self.assertFalse(H.msr_command(["modprobe", "--remove", "msr"]))

    def test_fd_holders(self):
        os.makedirs(self.r + "/proc/4242/fd"); os.makedirs(self.r + "/proc/4243/fd")
        os.symlink("/dev/cpu/1/msr", self.r + "/proc/4242/fd/3")
        os.symlink("/dev/null", self.r + "/proc/4243/fd/3")
        self.assertEqual(H.msr_fd_holders(self.r), [(4242, "/dev/cpu/1/msr")])

    def test_allowlisted_peer_recorded_on_process(self):
        m = self.hwdaemon()
        class L:
            def facts(self, pid): return {"pid": pid, "start": 3, "uid": 0, "ssh_peer": "192.0.2.250", "lineage": []}
        m.lin = L()
        m.hw_tamper("msr_load", "msr", 50, "執行 modprobe msr")
        self.assertEqual(self.g.lights.value("192.0.2.250"), 63)
        self.assertEqual(self.g.lights.value("proc:50@3"), 55)

    def hwdaemon(self):
        m = self.daemon()
        m.hw, m.lin, m.hw_recent = True, None, {}
        return m

    def test_tamper_goes_to_gate_and_lowers_bit4(self):
        m = self.hwdaemon()
        m.hw_tamper("boot_write", "/etc/default/grub", None, "test")
        pend = self.pend("review_hardware")
        self.assertEqual(len(pend), 1)
        rows = self.log.rows()
        v = [r for r in rows if r["event"] == "violation"]
        self.assertEqual((v[-1]["data"]["subject"], v[-1]["data"]["bit"], self.g.lights.value("local:unknown")), ("local:unknown", 4, 55))
        self.assertTrue(self.ok(pend[0]))
        ex = [r for r in self.log.rows() if r["event"] == "executed"][-1]
        self.assertTrue(ex["data"]["acknowledged"])
        self.assertEqual(self.g.lights.value("local:unknown"), 55)    # 知悉不等於豁免
        m.hw_tamper("boot_write", "/etc/default/grub", None, "test")   # 60 秒內重複不重記
        self.assertEqual(len([r for r in self.log.rows() if r["event"] == "violation"]), 1)

    def test_tamper_attributed_to_ssh_source(self):
        m = self.hwdaemon()
        class L:
            def facts(self, pid): return {"pid": pid, "start": 5, "uid": 0, "ssh_peer": "198.51.100.77", "lineage": []}
        m.lin = L()
        m.hw_tamper("msr_access", "/dev/cpu/0/msr", 123, "fanotify")
        self.assertEqual(self.g.lights.value("198.51.100.77"), 55)
        self.assertEqual(self.pend("review_hardware")[0]["target"], "/dev/cpu/0/msr")

    def test_proc_subject(self):
        m = self.hwdaemon()
        class L:
            def facts(self, pid): return {"pid": pid, "start": 9, "uid": 0, "ssh_peer": None, "lineage": []}
        m.lin = L()
        m.hw_tamper("msr_load", "msr", 77, "執行 modprobe msr")
        self.assertEqual(self.g.lights.value("proc:77@9"), 55)

    def test_review_target_validation(self):
        self.assertIsNone(self.g.request("review_hardware", "bad target;rm", "x"))
        self.assertEqual(self.log.rows()[-1]["event"], "refused")
        self.assertIsNone(self.g.request("review_hardware", "/etc/shadow\nx", "x"))
        self.assertIn("review_hardware", config.HIGH_RISK)

    def test_config(self):
        c = config.build({"mode": "monitor"})
        self.assertTrue(c["hardware"]["enabled"])
        with self.assertRaises(config.ConfigError):
            config.build({"mode": "monitor", "hardware": {"boot_paths": ["../x"]}})

    def test_lights_subject_proc(self):
        m = Daemon.__new__(Daemon)
        self.assertEqual(m._subj("proc:1@2"), "proc:1@2")
        self.assertEqual(m._subj("local:unknown"), "local:unknown")

    def test_lockdown_step_opt_in(self):
        ok, msgs = H.lockdown_step(root=self.r, update=False)
        self.assertFalse(ok)                                   # 沒有 grub.d 不亂寫
        os.makedirs(self.r + "/etc/default/grub.d")
        self.assertEqual(H.lockdown_configured(self.r), (False, ""))
        ok, msgs = H.lockdown_step(root=self.r, update=False)
        self.assertTrue(ok)
        self.assertEqual(H.lockdown_configured(self.r), (True, "/etc/default/grub.d/zz-charter-shield-lockdown.cfg"))
        ok, msgs = H.lockdown_step(root=self.r, update=False)
        self.assertTrue(ok); self.assertIn("不重複", msgs[0])
        out = self.doc(self.r)
        self.assertTrue(any("已包含 lockdown" in m for _, m in out))

    def test_lockdown_configured_in_default_grub(self):
        put(self.r, "/etc/default/grub", 'GRUB_CMDLINE_LINUX="quiet lockdown=integrity"\n')
        self.assertEqual(H.lockdown_configured(self.r), (True, "/etc/default/grub"))


class PM(unittest.TestCase):
    """選用的可疑程序監看：用假的計數器資料測試，不需要 PMU。"""
    setUp, tearDown, gate, daemon = HW.setUp, HW.tearDown, HW.gate, HW.daemon

    def test_default_off(self):
        self.assertFalse(config.defaults()["hardware"]["perfmon"]["enabled"])
        with self.assertRaises(config.ConfigError):
            config.build({"mode": "monitor", "hardware": {"perfmon": {"min_miss_ratio": 1.5}}})

    def test_tracker_needs_consecutive_samples(self):
        from charter_shield import perfmon as PM_
        t = PM_.SuspectTracker(1000, 0.8, 3)
        self.assertIsNone(t.update("a", 5000, 5100, 1))
        self.assertIsNone(t.update("a", 5000, 5100, 1))
        hit = t.update("a", 5000, 5100, 1)
        self.assertEqual(hit["samples"], 3)
        self.assertIsNone(t.update("a", 5000, 5100, 1))          # 同一段只報一次

    def test_tracker_ignores_low_ratio_and_resets(self):
        from charter_shield import perfmon as PM_
        t = PM_.SuspectTracker(1000, 0.8, 2)
        self.assertIsNone(t.update("b", 5000, 50000, 1))         # 未命中多但比例低（正常吃記憶體）
        self.assertIsNone(t.update("b", 5000, 5100, 1))
        self.assertIsNone(t.update("b", 10, 10, 1))              # 中斷後重新計算
        self.assertIsNone(t.update("b", 5000, 5100, 1))
        self.assertIsNotNone(t.update("b", 5000, 5100, 1))
        self.assertIsNone(t.update("c", 5000, 5100, 0))          # 時間不前進不算
        t.forget(set())
        self.assertEqual(t.streak, {})

    def test_no_pmu_reports_cannot_detect(self):
        from unittest import mock
        from charter_shield import perfmon as PM_
        with mock.patch("os.listdir", return_value=["breakpoint", "software", "tracepoint"]):
            ok, why = PM_.pmu_available()
        self.assertFalse(ok); self.assertIn("PMU", why)

    def test_suspect_only_logs_warning(self):
        m = self.daemon()
        from charter_shield import perfmon as PM_

        class Fake:
            def __init__(self, seq): self.seq = list(seq); self.closed = False
            def delta(self):
                return self.seq.pop(0)
            def close(self):
                self.closed = True
        pid = os.getpid()
        from charter_shield.gate import proc_start
        key = (pid, proc_start(pid))
        m.cfg["hardware"]["perfmon"]["samples"] = 2
        m.cfg["hardware"]["perfmon"]["max_processes"] = 1
        m.pm = {"counters": {key: Fake([None, [9000000, 9100000], [9000000, 9100000]])}, "next": 0, "last": None,
                "tracker": PM_.SuspectTracker(1000000, 0.8, 2)}
        import charter_shield.daemon as D
        real = os.listdir
        with __import__("unittest").mock.patch.object(D.os, "listdir", lambda p: [str(pid)] if p == "/proc" else real(p)):
            m.pm_poll(100.0); m.pm_poll(101.0); m.pm_poll(102.0)
        rows = self.log.rows()
        w = [r for r in rows if r["event"] == "hardware_warn" and r["data"].get("what") == "perfmon_suspect"]
        self.assertEqual(len(w), 1)
        self.assertEqual(w[0]["data"]["subject"], f"proc:{pid}@{key[1]}")
        self.assertFalse([r for r in rows if r["event"] in ("violation", "pending", "executed")])
        self.assertEqual(self.g.lights.value(f"proc:{pid}@{key[1]}"), 63)
