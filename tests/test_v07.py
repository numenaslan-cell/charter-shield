"""v0.7.0 單元測試：(a)-(h) 補完已知弱點與新強化項目。"""
import os, socket, tempfile, threading, time, unittest
from pathlib import Path
from charter_shield import auditlog, config, detect, firewall, gate, hooks, jitter, priv_helper, util


class DummyFW:
    def __init__(self):
        self.calls = []
    def ban(self, ip, secs): self.calls.append(("ban", ip, secs))
    def slow(self, ip, secs): self.calls.append(("slow", ip, secs))
    def perm(self, net): self.calls.append(("perm", net))
    def remove(self, kind, x): self.calls.append(("remove", kind, x)); return True
    def cut(self, uid): self.calls.append(("cut", uid))
    def uncut(self, uid): self.calls.append(("uncut", uid)); return True


class DummyHost:
    def local_ips(self): return []
    def uid(self, u): return 33 if u == "www-data" else None
    def alive(self, pid, start): return False
    def comm(self, pid): return ""
    def kill(self, pid, start): pass
    def expiry(self, u): return ""
    def lock(self, u): pass
    def unlock(self, u, exp=""): pass
    def kill_sessions(self, ip, allow): return 0


class TestV07Hardening(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.cfg = config.build({"admin_allowlist": ["10.0.2.2"]})
        self.now = 1_700_000_000.0
        self.log = auditlog.AuditLog(self.dir / "state")
        self.fw = DummyFW()
        self.g = gate.Gate(self.cfg, self.log, self.fw, DummyHost(), mode="enforce", clock=lambda: self.now)

    def tearDown(self):
        self.log.close()
        self.tmp.cleanup()

    # (a) Unix socket + SO_PEERCRED
    def test_unix_socket_auth_hook_peercred(self):
        sock_path = str(self.dir / "auth.sock")
        srv = hooks.serve_unix(sock_path, lambda op, q: {"allow": True, "reason": "ok"}, max_slow=4, allowed_uids=(str(os.geteuid()),))
        try:
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.settimeout(5)
            s.connect(sock_path)
            s.sendall(b"GET /auth HTTP/1.1\r\nHost: localhost\r\nX-Real-IP: 203.0.113.5\r\n\r\n")
            resp = s.recv(4096).decode("utf-8", "replace")
            s.close()
            self.assertIn("204", resp)
        finally:
            srv.shutdown()
            srv.server_close()

    # (b) IPv6 /64 aggregation and ban
    def test_ipv6_prefix64_aggregation_and_ban(self):
        det = detect.Detector(self.cfg)
        outs = []
        for i in range(1, 7):
            outs.extend(det.auth(100.0 + i, f"2001:db8:abcd:1::{i}", f"user{i}", False, "ssh"))
        rules = [d["rule"] for d in outs]
        self.assertIn("spray_single", rules)
        d0 = next(d for d in outs if d["rule"] == "spray_single")
        self.assertEqual(d0["src"], "2001:db8:abcd:1::/64")

        self.assertTrue(self.g.auto("temp_ban", "2001:db8:abcd:1::99", 1))
        self.assertIn("2001:db8:abcd:1::/64", self.g.bans)
        self.assertTrue(self.g.release("2001:db8:abcd:1::42")["ok"])
        self.assertNotIn("2001:db8:abcd:1::/64", self.g.bans)

        rs = firewall.Nft(self.cfg).ruleset([], enforce=True)
        self.assertIn("set ban6 { type ipv6_addr; flags interval,timeout; }", rs)
        self.assertIn("ip6 saddr & ffff:ffff:ffff:ffff::", rs)

    # (c) Anti-SYN-spoof: unconfirmed SYN only rate-limits, never bans
    def test_syn_only_never_bans_until_handshake_confirmed(self):
        det = detect.Detector(self.cfg)
        ip = "198.51.100.77"
        outs = []
        for p in range(1000, 1025):
            outs.extend(det.syn(100.0 + p * 0.01, ip, p))
        self.assertTrue(outs)
        for d in outs:
            self.assertEqual(d["action"], "rate_limit")
            self.assertFalse(d["evidence"].get("handshake_confirmed", True))

        # After a completed handshake (web request), a later portscan can ban
        ip2 = "198.51.100.78"
        det.web(200.0, ip2, "/", 200)
        outs2 = []
        for p in range(1000, 1025):
            outs2.extend(det.syn(201.0 + p * 0.01, ip2, p))
        self.assertTrue(any(d["action"] == "temp_ban" for d in outs2))

    # (d) Privilege split helper over Unix socket
    def test_priv_helper_allowlist_and_client(self):
        sock_path = str(self.dir / "priv.sock")
        srv = priv_helper.PrivHelperServer(sock_path, self.cfg, service_user="", service_group="")
        srv.uids = {os.geteuid()}
        srv.fw = self.fw
        t = threading.Thread(target=srv.serve, daemon=True)
        t.start()
        for _ in range(50):
            if os.path.exists(sock_path):
                break
            time.sleep(0.05)
        try:
            cli = priv_helper.PrivClient(sock_path)
            self.assertIsNone(cli.ping())
            cli.ban("203.0.113.10", 600)
            self.assertEqual(self.fw.calls[-1], ("ban", "203.0.113.10", 600))
            with self.assertRaises(RuntimeError):
                cli.call("arbitrary_shell_exec")
        finally:
            srv.stop_ev.set()
            t.join(timeout=3)

    # (e) Cross-file HMAC log rotation + tamper detection
    def test_audit_log_rotation_and_cross_file_tamper(self):
        rot_dir = self.dir / "rot"
        log = auditlog.AuditLog(rot_dir, create=True, rotate_bytes=500, keep_files=5)
        try:
            for i in range(15):
                log.write("test_ev", idx=i, payload="x" * 60)
            segs = log.segment_files()
            self.assertGreaterEqual(len(segs), 3)
            # Re-open read-only and verify full chain across all files
            ro = auditlog.AuditLog(rot_dir, create=False)
            self.assertEqual(len(ro.rows()), 15)
            # Tamper with first rotated archive
            first = segs[0]
            raw = first.read_bytes()
            first.write_bytes(raw.replace(b'"idx": 0', b'"idx": 9'))
            with self.assertRaises(auditlog.LogError):
                auditlog.AuditLog(rot_dir, create=False)
        finally:
            log.close()

    # (f) Per-install threshold jitter
    def test_per_install_jitter_deterministic_bounded_and_hashed(self):
        c1 = config.build({"admin_allowlist": ["10.0.2.2"], "jitter": {"enabled": True, "max_pct": 0.20, "seed": "install-secret-A"}})
        c2 = config.build({"admin_allowlist": ["10.0.2.2"], "jitter": {"enabled": True, "max_pct": 0.20, "seed": "install-secret-B"}})
        j1a, h1a = jitter.apply_jitter(c1, self.dir / "ja")
        j1b, h1b = jitter.apply_jitter(c1, self.dir / "ja")
        j2, h2 = jitter.apply_jitter(c2, self.dir / "jb")
        self.assertEqual(h1a, h1b)
        self.assertEqual(len(h1a), 16)
        self.assertNotEqual(h1a, h2)
        base_ports = c1["rules"]["portscan"]["min_ports"]
        self.assertLessEqual(abs(j1a["rules"]["portscan"]["min_ports"] - base_ports), int(round(base_ports * 0.20)) + 1)
        # Disabled jitter returns exact defaults and empty hash
        off = config.build({"admin_allowlist": ["10.0.2.2"], "jitter": {"enabled": False}})
        joff, hoff = jitter.apply_jitter(off, self.dir / "joff")
        self.assertEqual(hoff, "")
        self.assertEqual(joff["rules"]["portscan"]["min_ports"], base_ports)

    # (g) Key-only SSH prereq check & rollback
    def test_ssh_keys_prereq_and_rollback(self):
        fake_root = self.dir / "fakeroot"
        (fake_root / "root" / ".ssh").mkdir(parents=True)
        ok0, _ = priv_helper.check_ssh_keys_prereq(["root"], root=str(fake_root))
        self.assertFalse(ok0)
        ak = fake_root / "root" / ".ssh" / "authorized_keys"
        ak.write_text("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKeyOnly admin@lab\n")
        os.chmod(ak, 0o600)
        ok1, msg1 = priv_helper.check_ssh_keys_prereq(["root"], root=str(fake_root))
        self.assertTrue(ok1, msg1)

        conf_d = self.dir / "sshd_config.d"
        # Failing test_cmd rolls back the file
        ok_bad, _ = priv_helper.apply_ssh_keys_only(str(conf_d), test_cmd=("false",), reload_cmd=None)
        self.assertFalse(ok_bad)
        self.assertFalse((conf_d / "99-charter-shield-keys-only.conf").exists())
        # Passing test_cmd keeps the drop-in
        ok_good, _ = priv_helper.apply_ssh_keys_only(str(conf_d), test_cmd=("true",), reload_cmd=None)
        self.assertTrue(ok_good)
        txt = (conf_d / "99-charter-shield-keys-only.conf").read_text()
        self.assertIn("PasswordAuthentication no", txt)

    # (h) Approval-flood coalescing + rate limit + summary
    def test_approval_flood_coalescing_rate_limit_and_summary(self):
        rids = []
        for i in range(10):
            rids.append(self.g.request("perm_ban", f"198.51.100.{i + 1}", "repeat offender"))
        # All 10 IPv4 perm_ban requests coalesce into 1 pending request
        self.assertEqual(len(set(rids)), 1)
        self.assertEqual(len(self.g.pending), 1)
        p = self.g.pending[rids[0]]
        self.assertEqual(p["count"], 10)
        self.assertEqual(len(p["targets"]), 10)
        summ = self.g.pending_summary()
        self.assertEqual(summ["perm_ban"]["requests"], 1)
        self.assertEqual(summ["perm_ban"]["total_events"], 10)
        # Rate limit stops flood after max_pending_requests_per_minute
        for i in range(15):
            self.g.request("perm_ban", f"198.51.100.{50 + i}", "flood")
        self.assertIsNone(self.g.request("perm_ban", "198.51.100.200", "over limit"))
        # Admin manual request still succeeds
        self.assertIsNotNone(self.g.request("perm_ban", "198.51.100.201", "manual", by="root"))


if __name__ == "__main__":
    unittest.main()
