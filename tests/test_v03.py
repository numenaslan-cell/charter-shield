import base64, http.client, json, os, shutil, subprocess, sys, tempfile, time, unittest
from pathlib import Path
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent)); sys.path.insert(0, str(HERE))
from charter_shield import config, hooks, integrity, lights as L
from charter_shield.auditlog import AuditLog
from charter_shield.daemon import Daemon
from charter_shield.detect import Detection, Detector
from charter_shield.firewall import Egress, NullFirewall
from charter_shield.gate import Gate, Host, Refused
from test_shield import CFG, FakeHost, rules

IP = "198.51.100.5"
SIX = ["agent_signature", "no_backoff", "tempo_regular", "trap_path", "robots", "admin_probe"]


def det(rule, src=IP, action="log", **kw):
    return Detection(rule, src, "t", kw.pop("ev", {}), 0, src, action, **kw)


class H3(FakeHost):
    def __init__(self):
        super().__init__(); self.sess, self.q = [], []
    def kill_sessions(self, ip): self.sess.append(ip); return 1
    def quarantine(self, p, roots, dest): self.q.append(p); return dest + "/x"


class V3(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.cfg = config.build(CFG)
        self.log = AuditLog(self.d)
        self.fw, self.host, self.now = NullFirewall(), H3(), 1000.0
        self.g = self.gate()

    def gate(self, **kw):
        return Gate(self.cfg, self.log, self.fw, self.host, clock=lambda: self.now, **kw)

    def tearDown(self):
        self.log.close(); shutil.rmtree(self.d)

    def daemon(self):
        m = Daemon.__new__(Daemon)
        m.cfg, m.gate, m.det, m.log = self.cfg, self.g, Detector(self.cfg), self.log
        m.counts, m.recent_files, m.pam_seen, m.warned = {}, [], {}, {}
        m.det.bait = hooks.new_bait()
        return m

    def pend(self, a): return [p for p in self.g.pending.values() if p["action"] == a]
    def ok(self, p): return self.g.decide(p["id"], True, p["phrase"])["ok"]

    def test_bits(self):
        self.assertEqual(L.clear(63, 1), 62); self.assertEqual(L.clear(63, 6), 31)
        self.assertEqual(L.MASKS, {"web": 8, "login": 9, "admin": 40})
        self.assertEqual((L.codon(63), L.translate(63), L.codon(0), L.translate(0)), ("AAA", "K", "TTT", "F"))
        self.assertTrue(set(L.RULE_BITS) - {"hardware_tamper"} <= set(self.cfg["rules"]))   # hardware_tamper 由硬體防線直接產生
        self.assertIn("APPENDIX-6BIT.md", integrity.bound_files())
        self.assertIn("陳嗣傑", (config.ROOT / "APPENDIX-6BIT.md").read_text())

    def test_masks_and_waive(self):
        g = self.g
        self.assertEqual(g.lights.value(IP), 63)
        self.assertEqual(g.access(IP, "admin"), (False, "unauthenticated"))
        self.assertTrue(g.access(IP, "admin", True)[0])
        g.handle_all([det("agent_signature")])
        self.assertTrue(g.access(IP, "web")[0]); self.assertEqual(g.login_check(IP, "u"), (False, "mask"))
        g.handle_all([det("admin_probe")])
        self.assertEqual(g.access(IP, "admin", True), (False, "mask"))
        self.now += 10 ** 7
        self.assertEqual(self.gate().lights.value(IP), 30)          # 不隨時間恢復，重啟仍在
        self.assertFalse(g.waive(IP, "all", " ")["ok"])
        self.assertTrue(g.waive(IP, "bit1", "誤判")["ok"])
        self.assertEqual(g.lights.value(IP), 31)
        self.assertTrue(g.waive(IP, "all", "x")["ok"]); self.assertEqual(self.gate().lights.value(IP), 63)
        g.handle_all([det("trap_path", "192.0.2.250")])
        self.assertEqual(g.lights.value("192.0.2.250"), 63)

    def test_one_per_event(self):
        self.g.handle_all([det("robots"), det("trap_path"), det("tempo_regular")])
        self.assertEqual(self.g.lights.value(IP), 55)
        for _ in range(5): self.g.handle_all([det("tempo_sustained")])
        self.assertEqual(len(self.g.lights.active(IP)), 2)

    def test_recidivism(self):
        for _ in range(2): self.g.handle_all([det("robots")])
        self.assertFalse(self.pend("perm_ban"))
        self.g.handle_all([det("robots")])
        self.assertEqual(self.g.access(IP, "web"), (False, "recidivist"))
        self.assertEqual(len(self.pend("perm_ban")), 1); self.assertEqual(self.fw.sets["perm"], {})
        for r in SIX[:5]: self.g.handle_all([det(r, "198.51.100.6")])
        self.assertTrue(self.g.lights.recidivist("198.51.100.6"))

    def test_doubling(self):
        got = []
        for i in range(9):
            self.g.handle_all([det("robots", action="temp_ban")]); got.append(self.fw.sets["ban"][IP]); self.now += 100000; self.g.expire()
        self.assertEqual(got, [900, 1800, 3600, 7200, 14400, 28800, 57600, 86400, 86400])

    def test_purge(self):
        g = self.g
        g.link(IP, "files", "/var/www/a.php"); g.link(IP, "procs", "500@77"); g.link(IP, "accounts", "alice")
        for r in SIX: g.handle_all([det(r)])
        self.assertEqual(g.lights.value(IP), 0)
        p = self.pend("purge")[0]
        self.assertEqual((self.host.sess, self.host.q, self.host.killed, g.revoked), ([], [], [], []))
        g.link(IP, "files", "/var/www/later.php")
        self.assertTrue(self.ok(p))
        self.assertEqual((self.host.sess, self.host.q, self.host.killed), ([IP], ["/var/www/a.php"], [500]))
        self.assertEqual(self.gate().revoked[0]["accounts"], ["alice"])

    def test_quarantine(self):
        root = os.path.realpath(self.d) + "/www"; os.mkdir(root)
        f = root + "/a.php"; Path(f).write_text("x"); out = os.path.realpath(self.d) + "/o"; Path(out).write_text("x")
        os.symlink(out, root + "/l.php")
        for bad in (out, root + "/l.php"):
            with self.assertRaises(Refused): Host().quarantine(bad, [root], self.d + "/q")
        to = Host().quarantine(f, [root], self.d + "/q")
        self.assertTrue(os.path.exists(to) and not os.path.exists(f))

    def test_egress(self):
        g = self.g
        with self.assertRaises(Refused): g.check("egress_on", "alice")
        with self.assertRaises(Refused): g.check("egress_allow", "www-data,203.0.113.5")
        g.request("egress_on", "www-data", "t")
        self.assertFalse(hasattr(g.egress, "pol"))
        self.assertTrue(self.ok(self.pend("egress_on")[0]))
        with self.assertRaises(Refused): g.check("egress_allow", "www-data,0.0.0.0/0")
        g.request("egress_allow", "www-data,203.0.113.5", "t"); self.ok(self.pend("egress_allow")[0])
        e = NullFirewall(); self.gate(egress=e, replay_only_egress=True)
        self.assertEqual(e.pol, {33: {"203.0.113.5/32"}})
        rs = Egress(self.cfg).ruleset(e.pol)
        self.assertLess(rs.index("dport"), rs.index("@ok33_4")); self.assertIn("shield-egress-33", rs)

    def test_detect(self):
        cfg = config.build({**CFG, "rules": {"forged_ua": {"claims": ["googlebot=66.249.64.0/19"]}, "robots": {"disallow": ["/private/"]}}})
        d = Detector(cfg)
        self.assertEqual(rules(d.web(0, IP, "/%2eshield-trap/x", 404)), ["trap_path"])
        self.assertEqual(rules(d.auth(0, IP, "svc_backup_adm", False)), ["honey_account"])
        self.assertEqual(rules(d.web(0, IP, "/", 200, False, "Googlebot/2.1")), ["forged_ua"])
        self.assertEqual(d.web(0, "66.249.64.1", "/", 200, False, "Googlebot/2.1"), [])
        f = lambda *a: [x for i in range(10) for x in rules(d.web(i * 7 + i % 3, *a))]
        self.assertEqual(f("198.51.100.7", "/private/a", 200), ["robots"])
        self.assertEqual(f("198.51.100.8", "/admin/a", 403), ["admin_probe"])
        self.assertEqual(f("198.51.100.9", "/a", 400), ["bad_protocol"])
        self.assertEqual([x for i in range(10) for x in rules(d.retry(i, IP))], ["no_backoff"])
        hits = [i + 1 for i in range(20) if "ultra_slow" in rules(d.auth(i * 2400, "198.51.100.10", "bob", False))]
        self.assertEqual(hits[0], 10)

    def test_hooks(self):
        m = self.daemon()
        q = lambda **k: {"ip": IP, "uri": "/", "ua": "", "area": "", "user": "", "authed": False, "mfa": False, "cred": "", **k}
        body = m.hook("trap", q(uri=self.cfg["deception"]["bait_path"]))["body"]
        tok = m.det.bait["token"]; self.assertIn(tok, body)
        self.assertEqual(self.g.lights.value(IP), 55)
        self.assertEqual(m.hook("auth", q())["reason"], "mask")
        c = hooks.creds("Basic " + base64.b64encode(f"x:{tok}".encode()).decode(), "")
        m.hook("auth", q(ip="198.51.100.6", cred=c))
        self.assertEqual(self.pend("perm_ban")[0]["target"], "198.51.100.6/32")
        self.assertFalse(m.hook("check", {"ip": "198.51.100.7", "user": "svc_backup_adm", "svc": "ssh", "device": ""})["allow"])
        self.assertIn("198.51.100.7", m.pam_seen)
        m.dispatch(("auth", time.time(), "198.51.100.7", "svc_backup_adm", False, "ssh"))
        self.assertNotIn("auth", m.counts)
        self.cfg["deception"]["tarpit"] = True
        self.g.handle_all([det("robots")])
        self.assertEqual(m.hook("auth", q())["delay"], 3)

    def test_device(self):
        m = self.daemon(); dev = "d" * 32
        a = lambda op, ip, ok=False, device="": m.hook(op, {"ip": ip, "user": "amy", "ok": ok, "svc": "web", "device": device})
        a("report", "198.51.100.1", True, dev)
        for i in range(2, 5): a("report", f"198.51.100.{i}")
        self.assertIn("amy", self.g.guards)
        a("check", "198.51.100.20")
        self.assertFalse(a("check", "198.51.100.21")["allow"])
        self.assertTrue(a("check", "198.51.100.22", device=dev)["allow"])
        a("report", "198.51.100.22", True, dev)
        self.assertEqual(self.g.lights.value("198.51.100.22"), 63)
        self.assertEqual(self.g.lights.value("acct:amy"), 59)

    def test_http(self):
        m = self.daemon()
        srv = hooks.serve("127.0.0.1:0", m.hook, 2)
        def get(h):
            c = http.client.HTTPConnection("127.0.0.1", srv.server_address[1]); c.request("GET", "/auth", headers=h)
            return c.getresponse().status
        self.assertEqual(get({}), 400)
        self.assertEqual(get({"X-Real-IP": IP}), 204)
        self.assertEqual(get({"X-Real-IP": IP, "X-Original-URI": "/admin/"}), 401)
        self.g.handle_all([det("trap_path")])
        self.assertEqual(get({"X-Real-IP": IP}), 403)
        c = http.client.HTTPConnection("127.0.0.1", srv.server_address[1])
        c.request("GET", "/trapconfig.ini", headers={"X-Real-IP": IP, "X-Original-URI": self.cfg["deception"]["bait_path"]})
        self.assertEqual(c.getresponse().status, 200)
        srv.shutdown(); srv.server_close()

    def test_pam_fallback(self):
        src = (config.ROOT / "deploy/charter-shield-pam").read_text()
        p, conf = self.d + "/pam", self.d + "/c.json"
        Path(p).write_text(src.replace("/run/charter-shield/hook.sock", self.d + "/none").replace("/etc/charter-shield/config.json", conf).replace("OWNER = 0", f"OWNER = {os.geteuid()}"))
        run = lambda: subprocess.run([sys.executable, p, "check"], env={"PAM_RHOST": IP, "PAM_USER": "u"}).returncode
        self.assertEqual(run(), 0)
        Path(conf).write_text(json.dumps({"hooks": {"fail_mode": "closed"}}))
        self.assertEqual(run(), 1)
        with self.assertRaises(config.ConfigError): config.build({**CFG, "hooks": {"http_listen": "0.0.0.0:80"}})


if __name__ == "__main__":
    unittest.main()
