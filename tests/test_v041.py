"""0.4.1 審查修正的回歸測試。"""
import contextlib, importlib.machinery, importlib.util, io, json, os, queue, socket, subprocess, sys, threading, time, unittest
from pathlib import Path
from unittest import mock
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent)); sys.path.insert(0, str(HERE)); sys.path.insert(0, str(HERE.parent / "examples/python"))
import test_v03 as T
from test_v03 import IP, det
from test_shield import CFG
from charter_shield import attrib, cli, collect, config, daemon, detect, firewall, gate, hooks, lights, util
from charter_shield.auditlog import AuditLog, LogError
from charter_shield.daemon import Daemon, Paths
from charter_shield.gate import Host, Refused
import shield_client


def pam():
    ld = importlib.machinery.SourceFileLoader("pamx", str(config.ROOT / "deploy/charter-shield-pam"))
    m = importlib.util.module_from_spec(importlib.util.spec_from_loader("pamx", ld))
    with mock.patch.object(sys, "dont_write_bytecode", True): ld.exec_module(m)
    return m


class V41(unittest.TestCase):
    setUp, tearDown, gate, daemon, pend, ok = T.V3.setUp, T.V3.tearDown, T.V3.gate, T.V3.daemon, T.V3.pend, T.V3.ok

    def dm(self):
        m = self.daemon(); m.paths = Paths(self.d); m.paths.state = self.d
        m.mem = self.d + "/memory.json"; m.learned, m.learned_dirty = {}, False
        return m

    # 權限
    def test_state_dir_must_be_private(self):
        os.chmod(self.d, 0o777)
        with self.assertRaises(LogError): AuditLog(self.d, create=False)

    def test_key_and_save_refuse_symlink(self):
        m = self.dm(); victim = self.d + "/v"; Path(victim).write_text("x" * 64)
        os.symlink(victim, self.d + "/k.key")
        with self.assertRaises(OSError): m._key("k.key")
        os.symlink(victim, self.d + "/s.tmp")
        with self.assertRaises(OSError): m._save(self.d + "/s", {})
        self.assertEqual(len(m._key("good.key")), 64)
        self.assertEqual(os.stat(self.d + "/good.key").st_mode & 0o777, 0o600)

    def test_installer_guards(self):
        s = (config.ROOT / "install.sh").read_text()
        self.assertIn("/opt/agent-shield", s); self.assertIn("-o root -g root", s)

    # 注入
    def test_nft_rejects_scope_and_kind(self):
        for bad in ("fe80::1%x }; flush ruleset", "1.2.3.4 }"):
            with self.assertRaises(ValueError): firewall._ip(bad)
        with self.assertRaises(ValueError): util.norm_ip("fe80::1%eth0")
        with self.assertRaises(ValueError): firewall.Nft(self.cfg).remove("allow", IP)
        with self.assertRaises(ValueError): firewall.Egress(self.cfg).ruleset({33: {"1.2.3.4 }; flush ruleset"}})

    def test_unlock_validates_expiry(self):
        with self.assertRaises(Refused): Host().unlock("bob", "--root=/x")

    def test_config_validation(self):
        for over in ({"admin_allowlist": ["::ffff:192.0.2.1"]}, {"host": {"web_roots": ["/"]}},
                     {"shielding": {"ssh_meter": {"ports": ["٢"]}}}, {"response": {"max_pending": float("inf")}},
                     {"rules": {"tempo_sustained": {"window": 3}}}):
            with self.assertRaises(config.ConfigError): config.build({**CFG, **over})
        with self.assertRaises(Refused): self.g.check("kill_process", "٥٠٠@77")

    # 紀錄偽造
    def test_ssh_cert_id_spoof(self):
        l = "Failed publickey for bob from 198.51.100.5 port 22 ssh2: RSA-CERT SHA256:abc ID x from 203.0.113.9 port 22 ssh2: RSA SHA256:q (serial 1) CA RSA SHA256:z"
        self.assertEqual(collect.parse_ssh(l)[0], "198.51.100.5")
        self.assertEqual(collect.parse_ssh("Failed publickey for bob from 198.51.100.5 port 22 ssh2: ED25519 SHA256:abc")[0], IP)

    def test_syslog_prefix(self):
        self.assertIsNone(collect.parse_syslog("app h sshd[1]: Failed password for b from 1.2.3.4 port 5 ssh2"))

    def test_web_msec_spoof(self):
        l = '1.2.3.4 - - [30/Dec/2026:00:00:00 +0000] "GET / HTTP/1.1" 200 1 "-" "ua msec=5.0'
        self.assertFalse(collect.parse_web(l)[4])

    def test_web_future_ts_clamped(self):
        m = self.dm(); seen = []
        m.dispatch = seen.append
        class Tl:
            def lines(s): return ['1.2.3.4 - - [30/Dec/2026:00:00:00 +0000] "GET / HTTP/1.1" 200 1 "-" "u" msec=99999999999.0']
        m.tails = [("web", Tl())]; m.poll_files()
        self.assertLess(abs(seen[0][1] - time.time()), 5)

    def test_hook_malformed(self):
        self.assertIsNone(collect.parse_hook("[" * 100000))
        r = collect.parse_hook('{"ip":"1.2.3.4","user":"\\ud800' + "a" * 500 + '"}')
        r[1].encode(); self.assertEqual(len(r[1]), 128)

    def test_tail_fifo_and_rotation(self):
        f = self.d + "/fifo"; os.mkfifo(f)
        self.assertIsNone(collect.Tail(f).f)
        p = self.d + "/l"; Path(p).write_text(""); t = collect.Tail(p)
        with open(p, "w") as h: h.write(("x" * 1000 + "\n") * 5000)
        os.rename(p, p + ".1"); Path(p).write_text("new\n")
        self.assertEqual(len(t.lines()), 5001)

    def test_path_normalisation(self):
        d = detect.Detector(self.cfg)
        self.assertTrue(d.is_trap("//x/../.shield-trap/a"))
        self.assertTrue(d.web(1, IP, "/%252eshield-trap/a", 200))
        m = self.dm()
        r = m.hook("auth", {"ip": IP, "uri": "//admin/x", "ua": "", "area": "", "user": "", "authed": False, "mfa": False, "cred": ""})
        self.assertEqual(r["reason"], "unauthenticated")

    def test_fake_sshd_lineage(self):
        self.assertFalse(attrib._real_sshd(os.getpid()))

    # 清理
    def test_quarantine_hardlink_and_dir_symlink(self):
        base = os.path.realpath(self.d); root = base + "/www"; os.mkdir(root)
        out = base + "/out"; os.mkdir(out); Path(out + "/a.php").write_text("keep"); os.chmod(out + "/a.php", 0o644)
        os.symlink(out, root + "/d")
        with self.assertRaises(Refused): Host().quarantine(root + "/d/a.php", [root], base + "/q")
        os.link(out + "/a.php", root + "/h.php")
        to = Host().quarantine(root + "/h.php", [root], base + "/q")
        self.assertEqual(os.stat(out + "/a.php").st_mode & 0o777, 0o644)
        self.assertEqual(Path(to).read_text(), "keep")

    def test_kill_sessions_uses_pidfd_and_normalises(self):
        me = os.getpid(); killed = []
        ss = subprocess.CompletedProcess([], 0, f'0 0 [::1]:22 [::ffff:198.51.100.5]:5555 users:(("sshd",pid={me},fd=4))\n')
        h = Host()
        with mock.patch.object(gate.subprocess, "run", return_value=ss), mock.patch.object(gate, "proc_comm", return_value="sshd"), \
             mock.patch.object(gate.os, "getpid", return_value=-5), mock.patch.object(Host, "kill", lambda s, p, st: killed.append((p, st))):
            self.assertEqual(h.kill_sessions(IP), 1)
        self.assertEqual(killed[0], (me, gate.proc_start(me)))

    def test_proc_comm_bad_bytes(self):
        p = subprocess.Popen([sys.executable, "-c", "import ctypes,time;ctypes.CDLL(None).prctl(15,b'\\xff\\xfe');print('r',flush=True);time.sleep(9)"], stdout=subprocess.PIPE)
        try:
            p.stdout.readline(); self.assertTrue(gate.proc_comm(p.pid))
        finally:
            p.kill(); p.wait(); p.stdout.close()

    # 確認字串
    def test_confusables(self):
        self.assertEqual(util.safe_display("\u0430\u3164\u202e中"), "\\u0430\\u3164\\u202e中")
        self.assertEqual(util.confirm_text("a  b\\"), "a\\u0020\\u0020b\\\\")
        rid = self.g.request("perm_ban", IP, "x\u0430y")
        self.assertIn("\\u0430", self.g.pending[rid]["reason"])
        self.assertEqual(json.loads(cli._json({"a": "\u202e中"})), {"a": "\u202e中"})
        self.assertNotIn("\u202e", cli._json({"a": "\u202e"}))

    def test_pending_evidence_not_truncated(self):
        p = {"id": "1", "action": "purge", "target": IP, "expires": 0, "reason": "r", "phrase": "p", "evidence": {"files": ["f" * 900, "LAST"]}}
        o = io.StringIO()
        with contextlib.redirect_stdout(o): cli.show_pending(p)
        self.assertIn("LAST", o.getvalue())

    # PAM
    def test_pam_fallback_edges(self):
        m = pam(); m.OWNER = os.geteuid(); m.CONF = self.d + "/c.json"
        Path(m.CONF).write_text(json.dumps({"admin_allowlist": ["192.0.2.0/24"], "hooks": {"fail_mode": "closed"}}))
        self.assertEqual(m.fallback(IP), 1); self.assertEqual(m.fallback("192.0.2.9"), 0); self.assertEqual(m.fallback("127.0.0.1"), 0)
        Path(m.CONF).write_text(json.dumps({"mode": "monitor", "hooks": {"fail_mode": "closed"}}))
        self.assertEqual(m.fallback(IP), 0)
        Path(m.CONF).write_text("[]"); self.assertEqual(m.fallback(IP), 0)

    def test_pam_bad_reply(self):
        m = pam(); m.OWNER = os.geteuid(); m.SOCK = self.d + "/s"; m.CONF = self.d + "/none"
        srv = socket.socket(socket.AF_UNIX); srv.bind(m.SOCK); srv.listen(1)
        def go():
            c, _ = srv.accept(); c.recv(999); c.sendall(b"[]\n"); c.close()
        threading.Thread(target=go).start()
        with mock.patch.dict(os.environ, {"PAM_RHOST": IP, "PAM_USER": "u"}), mock.patch.object(sys, "argv", ["x", "check"]):
            self.assertEqual(m.main(), 0)
        srv.close()

    def test_expired_check_not_consumed(self):
        m = self.dm(); box = queue.Queue(1)
        m.dispatch(("hook", "check", {"ip": IP, "user": "u", "svc": "ssh", "device": "", "deadline": 0}, box))
        self.assertIsNone(box.get()); self.assertFalse(self.g.inflight)

    def test_honey_does_not_block_allowlist(self):
        m = self.dm()
        self.assertTrue(m.hook("check", {"ip": "192.0.2.250", "user": "svc_backup_adm", "svc": "ssh", "device": ""})["allow"])

    def test_client_truncates(self):
        s = shield_client.Shield(callback_key=b"k"); got = {}
        s._ask = lambda **k: got.update(k)
        s.check(IP, "u" * 9000); self.assertEqual(len(got["user"]), 128)
        self.assertFalse(s.on_callback(b"{}", "é"))
        s.report(IP, "u", False, "pw"); fp = got["pwfp"]
        s.report(IP, "u", False, "pw"); self.assertEqual(fp, got["pwfp"]); self.assertEqual(len(fp), 64)

    # 資源
    def test_detector_caps(self):
        d = detect.Detector(self.cfg)
        with mock.patch.object(detect, "MAX_TRACKED", 100):
            for i in range(500): d.syn(1, f"10.0.{i // 250}.{i % 250}", 80)
            self.assertLessEqual(len(d.ports), 101)
        q = detect.Distinct(10)
        for i in range(50): q.add(1, i, 100)
        self.assertEqual(len(q.d), 10)
        self.assertEqual(d.fail_src["x"].maxlen, d.lim)
        with mock.patch.object(detect, "MAX_ALL", 20):
            for i in range(50): d.auth(1, f"10.1.0.{i}", f"u{i}", False)
        self.assertEqual(len(d.fail_all), 20)

    def test_flood_suppressed(self):
        for i in range(130): self.g.handle_all([det("portscan", f"10.0.0.{i}")])
        self.assertEqual(sum(r["event"] == "detection" for r in self.log.rows()), 120)
        self.now += 61; self.g.handle_all([det("portscan")])
        self.assertTrue(any(r["event"] == "flood_suppressed" for r in self.log.rows()))

    def test_queue_and_conn_limits(self):
        q = queue.Queue(1); self.assertTrue(collect.offer(q, 1)); self.assertFalse(collect.offer(q, 2))
        m = self.dm(); m.q = q; self.assertIsNone(m._ask("check", {}))
        srv = socket.socket(socket.AF_UNIX); srv.bind(self.d + "/l"); srv.listen(5)
        ev = threading.Event(); m._serve(srv, lambda c: ev.wait(5), limit=1)
        a = socket.socket(socket.AF_UNIX); a.connect(self.d + "/l"); time.sleep(0.1)
        b = socket.socket(socket.AF_UNIX); b.connect(self.d + "/l"); b.settimeout(3)
        self.assertEqual(b.recv(1), b"")
        ev.set(); a.close(); b.close()

    def test_known_evicts_partially(self):
        d = {i: i for i in range(101)}; util.cap(d, 100); self.assertEqual(len(d), 90); self.assertIn(100, d)

    def test_pending_reserve(self):
        self.g.r["approval_coalesce_seconds"] = 0
        self.g.r["max_pending_requests_per_minute"] = 100
        for i in range(25): self.g.request("perm_ban", f"10.0.0.{i}", "r")
        self.assertEqual(len(self.g.pending), 18)
        self.assertTrue(self.g.request("perm_ban", "10.9.9.9", "r", by="root"))

    # storm
    def storm(self, ips):
        for i, ip in enumerate(ips): self.g.policy.failed(ip, f"u{i}", "ssh")

    def test_storm_release_grace(self):
        ips = [f"203.0.113.{i}" for i in range(6)]
        self.storm(ips); self.assertIn("ssh", self.g.policy.storm)
        self.assertTrue(self.g.release("ssh")["ok"])
        self.storm(ips); self.assertNotIn("ssh", self.g.policy.storm)
        self.now += 901; self.storm(ips); self.assertIn("ssh", self.g.policy.storm)

    def test_storm_ipv6_prefix(self):
        self.storm([f"2001:db8::{i}" for i in range(8)]); self.assertFalse(self.g.policy.storm)

    # IPv6、時鐘、復原
    def test_release_normalises(self):
        self.g.auto("hold", "2001:db8::1", 1, sync=True)
        self.assertTrue(self.g.release("2001:DB8:0::1")["ok"])
        with self.assertRaises(Refused): self.g.check("block_subnet", "::ffff:10.0.0.0/120")

    def test_overlapping_perm(self):
        self.g.perms["10.0.0.0/24"] = "block_subnet"
        with self.assertRaises(Refused): self.g.check("perm_ban", "10.0.0.5")

    def test_clock_backwards(self):
        self.g.auto("temp_ban", IP, 1); rid = self.g.request("perm_ban", "10.0.0.1", "r")
        self.now -= 10 ** 6
        g2 = self.gate(); self.assertLessEqual(g2.bans[IP], self.now + 86400)
        g2.expire(); self.assertNotIn(rid, g2.pending)
        self.g.policy.load({"storm": {"ssh": 1e18}}); self.assertEqual(self.g.policy.storm["ssh"], self.now + 900)
        d = detect.Detector(self.cfg); d.fired[("trap_path", IP)] = 10 ** 7
        self.assertTrue(d.trap(5, IP, "/.shield-trap/x"))

    def test_hook_only_hold(self):
        self.cfg["shielding"]["shared"]["hook_only"] = True
        self.g.auto("hold", IP, 1); self.assertFalse(self.fw.sets["ban"])

    def test_interrupted_and_corrupt_memory(self):
        rid = self.g.request("perm_ban", IP, "r")
        self.g._w("approved", id=rid, action="perm_ban", target=IP + "/32", by="root")
        self.gate(); self.gate()
        self.assertEqual(sum(r["event"] == "interrupted" for r in self.log.rows()), 1)
        m = self.dm(); Path(m.mem).write_text("{bad"); os.chmod(m.mem, 0o600)
        with contextlib.redirect_stderr(io.StringIO()): m.restore()
        m._save(m.mem, {"known": [], "devices": {"a": "b"}}); m.restore()
        self.assertEqual(self.g.devices, {"a": "b"})

    def test_bad_event_skipped(self):
        m = self.dm()
        with contextlib.redirect_stderr(io.StringIO()): m.dispatch(("syn", 1, "nonsense", 1))
        self.assertEqual(m.counts["errors"], 1)

    # HMAC
    def test_log_surrogate_and_crash(self):
        self.log.write("x", s="\udcff")
        anchor = Path(self.d, "anchor").read_bytes()
        self.log.write("y"); Path(self.d, "anchor").write_bytes(anchor)   # 寫完紀錄、未更新錨點就當機
        self.log.close(); self.log = AuditLog(self.d)
        self.assertEqual(len(self.log.rows()), 2)

    def test_log_tamper_detected(self):
        self.log.write("a"); self.log.write("b")
        p = Path(self.d, "log.jsonl"); raw = p.read_bytes()
        p.write_bytes(raw.replace(b'"a"', b'"z"')); self.log._full -= 61
        with self.assertRaises(LogError): self.log.write("c")
        p.write_bytes(raw[:-5])
        self.log._full = time.monotonic()
        with self.assertRaises(LogError): self.log.write("c")

    def test_log_write_is_incremental(self):
        self.log.write("a")
        with mock.patch.object(AuditLog, "rows", side_effect=AssertionError): self.log.write("b")

    def test_probe_survives_counter_reset(self):
        self.assertTrue(cli.probe_blocked(5, 1, "PermissionError: [Errno 1]"))
        self.assertFalse(cli.probe_blocked(5, 5, ""))
        self.assertFalse(cli.probe_blocked(None, None, "PermissionError"))

    def test_perf_helpers(self):
        collect._web_ts.cache_clear(); collect._web_ts("30/Dec/2026:00:00:00 +0000"); collect._web_ts("30/Dec/2026:00:00:00 +0000")
        self.assertEqual(collect._web_ts.cache_info().hits, 1)
        self.assertAlmostEqual(detect._cv([1, 3], 2), 0.5)
