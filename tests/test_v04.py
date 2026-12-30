import hashlib, hmac, io, json, os, sys, threading, time, unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent)); sys.path.insert(0, str(HERE)); sys.path.insert(0, str(HERE.parent / "examples/python"))
import test_v03 as T
from test_v03 import IP, det
from test_shield import CFG
from charter_shield import config, firewall, hooks
from charter_shield.firewall import Egress, Nft
import shield_client


class V4(unittest.TestCase):
    setUp, tearDown, gate, daemon, pend, ok = T.V3.setUp, T.V3.tearDown, T.V3.gate, T.V3.daemon, T.V3.pend, T.V3.ok

    def att(self, m, ip, u, ok=False, svc="ssh", fp=None, dev=""):
        q = {"ip": ip, "user": u, "ok": ok, "svc": svc, "device": dev, "pwfp": fp}
        r = m.hook("check", q)
        if not r["allow"]:
            return r["reason"]
        return "stale" if m.hook("report", q).get("stale") else ""

    def test_storm(self):
        m = self.daemon()
        self.att(m, "198.51.100.1", "amy", True)
        res = [self.att(m, f"203.0.113.{i}", f"u{i}") for i in range(1, 10)]
        self.assertEqual(res, [""] * 5 + ["storm"] * 4)
        self.assertEqual(self.att(m, "198.51.100.1", "amy", True), "")
        self.assertEqual(self.att(m, "203.0.113.50", "x", svc="web"), "")
        g2 = self.gate(); g2.policy.load(json.loads(json.dumps(self.g.policy.dump())))
        self.assertEqual(g2.login_check("203.0.113.60", "z", svc="ssh"), (False, "storm"))
        self.now += 901
        self.assertEqual(self.att(m, "203.0.113.61", "z"), "")

    def test_strict_and_budget(self):
        m = self.daemon()
        self.assertEqual([self.att(m, IP, "bob") for _ in range(3)], ["", "", "ssh_strict"])
        self.assertTrue(self.g.release(IP)["ok"])
        self.assertEqual(self.att(m, IP, "bob"), "")
        for i in range(8):
            self.g.policy.failed(f"203.0.113.{i}", "carl", "web"); self.now += 1000
        self.assertEqual(self.att(m, "203.0.113.99", "carl", svc="web"), "budget")
        self.now += 86401
        self.assertEqual(self.att(m, "203.0.113.99", "carl", svc="web"), "")

    def test_stale(self):
        m = self.daemon(); fp = "a" * 64
        out = []
        for _ in range(20):
            out.append(self.att(m, IP, "bob", svc="web", fp=fp)); self.now += 2400
        self.assertEqual(out, [""] + ["stale"] * 19)
        self.assertEqual(self.g.lights.value(IP), 63)
        self.assertNotIn(fp, Path(self.d, "log.jsonl").read_text())
        self.assertEqual(sum(r["event"] == "stale_client" for r in self.log.rows()) > 0, True)
        res = [self.att(m, "198.51.100.8", "eve", svc="web", fp=f"{i:064x}") for i in range(4)]
        self.assertEqual(res, ["", "", "", "hold"])
        self.assertEqual(self.att(m, "198.51.100.9", "f", svc="web", fp="plaintext"), "")
        self.assertNotIn(("198.51.100.9", "f"), self.g.policy.stale.m)

    def test_shared(self):
        m = self.daemon(); dev = "d" * 32
        self.att(m, IP, "amy", True, "web", dev=dev)
        self.g.handle_all([det("trap_path")])
        q = lambda d, uri="/": {"ip": IP, "uri": uri, "ua": "", "area": "", "user": "", "authed": False, "mfa": False, "cred": "", "device": d}
        self.assertFalse(m.hook("auth", q(""))["allow"])
        self.assertFalse(m.hook("auth", q("x" * 32))["allow"])
        self.assertTrue(m.hook("auth", q(dev))["allow"])
        self.assertFalse(m.hook("auth", q(dev, "/.shield-trap/x"))["allow"])
        self.assertEqual(self.g.lights.value(self.g._dev(dev)), 55)
        self.assertEqual(len(self.g.lights.active(IP)), 1)
        self.assertEqual(hooks.cookie("a=1; shield_dev=abc"), "abc")

    def test_retention(self):
        self.g.handle_all([det("robots")]); self.now += 400 * 86400; self.g.retention()
        self.assertEqual(self.g.lights.value(IP), 47)
        self.cfg["lights"]["retention"]["enabled"] = True; self.g.retention()
        self.assertEqual(self.gate().lights.value(IP), 63)

    def test_egress(self):
        self.g.request("egress_enable", "www-data", "t", evidence={"allow": ["203.0.113.5/32"]})
        self.assertEqual(self.g.pol, {})
        self.assertTrue(self.ok(self.pend("egress_enable")[0]))
        self.g.request("egress_allow", "www-data,API.example.com", "t"); self.ok(self.pend("egress_allow")[0])
        self.assertEqual(self.gate().pol["www-data"]["allow"], {"203.0.113.5/32", "api.example.com"})
        e = Egress(self.cfg); e.CACHE = self.d + "/c.json"
        orig = firewall.resolve
        try:
            firewall.resolve = lambda n: ["192.0.2.7"]
            self.assertIn("192.0.2.7/32", e.expand({33: {"a.example"}})[33])
            firewall.resolve = lambda n: []
            self.assertIn("192.0.2.7/32", e.expand({33: {"a.example"}})[33])
        finally:
            firewall.resolve = orig
        self.assertIn("3128", e.ruleset({33: set()}))
        self.assertIn("@sshm4", Nft(self.cfg).ruleset([]))

    def test_attrib(self):
        m = self.daemon(); m.facts = {"/var/www/a.php": {"pid": 9, "uid": 1001, "ssh_peer": IP}, "500@77": {"pid": 500, "uid": 1001, "ssh_peer": IP, "lineage": []},
                                      "501@77": {"pid": 501, "uid": 1001, "lineage": ["sh[501@77]", "bash[500@77]"]}}
        m.feed(m.det.newfile(time.time(), "/var/www/a.php", "alice"))
        m.feed([det("tunnel", None, ev={"user": "alice"}) | {"key": "500@77"}])
        m.feed([det("tunnel", None, ev={"user": "alice"}) | {"key": "501@77"}])
        b = self.gate().purge_evidence(IP)["basis"]
        self.assertEqual(len(b), 3); self.assertTrue(all(v.startswith("recorded") for v in b.values()))

    def test_client(self):
        got = []
        class H(BaseHTTPRequestHandler):
            def log_message(self, *a): pass
            def do_POST(self):
                got.append((self.rfile.read(int(self.headers["Content-Length"])), self.headers["X-Shield-Signature"]))
                self.send_response(204); self.end_headers()
        srv = HTTPServer(("127.0.0.1", 0), H); threading.Thread(target=srv.handle_request, daemon=True).start()
        hooks.callback(f"http://127.0.0.1:{srv.server_address[1]}/r", b"k", {"src": IP, "accounts": [], "at": 100})
        for _ in range(50):
            if got: break
            time.sleep(0.05)
        c = shield_client.Shield(sock=self.d + "/none", callback_key=b"k")
        self.assertFalse(c.on_callback(got[0][0], "00")); self.assertTrue(c.on_callback(*got[0]))
        self.assertTrue(c.is_revoked("u", IP, 50)); self.assertFalse(c.is_revoked("u", IP, 150))
        srv.server_close()
        with self.assertRaises(config.ConfigError): config.build({**CFG, "hooks": {"callbacks": ["http://example.com/x"]}})


if __name__ == "__main__":
    unittest.main()
