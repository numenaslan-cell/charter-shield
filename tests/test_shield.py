import json, os, random, shutil, sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from charter_shield import collect, config, integrity
from charter_shield.auditlog import AuditLog, LogError
from charter_shield.detect import Detector, redact
from charter_shield.firewall import NullFirewall
from charter_shield.gate import Gate, Refused

CFG = {"admin_allowlist": ["192.0.2.250"], "protected_accounts": ["root", "boss"]}


def rules(ds):
    return [d["rule"] for d in ds]


class FakeHost:
    def __init__(self):
        self.killed, self.locked, self.procs = [], {}, {500: 77}
    def uid(self, u): return {"root": 0, "www-data": 33, "alice": 1001, "boss": 1002, "sudoer": 1003}.get(u)
    def is_admin(self, u): return u == "sudoer"
    def alive(self, pid, start): return self.procs.get(pid) == start
    def comm(self, pid): return "bash"
    def kill(self, pid, start): self.killed.append(pid)
    def expiry(self, u): return ""
    def lock(self, u): self.locked[u] = True
    def unlock(self, u, prev): del self.locked[u]
    def local_ips(self): return ["192.0.2.1"]


class T(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.cfg = config.build(CFG)
        self.det = Detector(self.cfg)
        self.log = AuditLog(self.d)
        self.fw, self.host, self.now = NullFirewall(), FakeHost(), 1000.0
        self.g = self.gate()

    def gate(self, **kw):
        return Gate(self.cfg, self.log, self.fw, self.host, clock=lambda: self.now, **kw)

    def tearDown(self):
        self.log.close(); shutil.rmtree(self.d)

    def feed(self, fn, items):
        out = []
        for i in items:
            out += fn(*i)
        return out

    # 設定
    def test_config_guards(self):
        for bad in ({}, {"admin_allowlist": ["x"]}, {**CFG, "nope": 1},
                    {**CFG, "rules": {"portscan": {"action": "perm_ban"}}},
                    {**CFG, "response": {"temp_ban_seconds": 999999}},
                    {**CFG, "rules": {"tunnel": {"action": "temp_ban"}}},
                    {**CFG, "rules": {"lockout_guard": {"trigger_failures": 5}}}):
            with self.assertRaises(config.ConfigError):
                config.build(bad)
        config.build({"mode": "monitor"})

    # 解析
    def test_parse_ssh(self):
        P = collect.parse_ssh
        self.assertEqual(P("Failed password for bob from 198.51.100.5 port 4444 ssh2"), ("198.51.100.5", "bob", False))
        self.assertIsNone(P("Failed password for invalid user x from 198.51.100.5 port 4444 ssh2"))
        self.assertEqual(P("Accepted publickey for bob from 2001:db8::1 port 1 ssh2: ED25519 SHA256:a"), ("2001:db8::1", "bob", True))
        # 使用者名稱夾帶假 IP
        self.assertEqual(P("Invalid user a from 203.0.113.9 port 22 from 198.51.100.5 port 4444")[0], "198.51.100.5")
        self.assertEqual(P("Failed password for a from 203.0.113.9 port 22 ssh2: z from 198.51.100.5 port 4444 ssh2")[0], "198.51.100.5")
        self.assertIsNone(collect.parse_syslog("Dec 30 01:02:03 h app[1]: sshd[2]: Failed password for b from 1.2.3.4 port 5 ssh2"))
        self.assertTrue(collect.parse_syslog("2026-12-30T01:02:03+08:00 h sshd-session[2]: Failed password for b from 1.2.3.4 port 5 ssh2"))

    def test_parse_web_hook(self):
        l = '198.51.100.5 - - [30/Dec/2026:01:02:03 +0000] "GET /a?b=1 HTTP/1.1" 404 10 "-" "ua"'
        self.assertEqual(collect.parse_web(l)[1:], ("198.51.100.5", "/a?b=1", 404, False, "ua"))
        self.assertEqual(collect.parse_web(l + " msec=100.250")[0], 100.25)
        self.assertIsNone(collect.parse_web("junk"))
        self.assertEqual(collect.parse_hook('{"ip":"198.51.100.5","user":"a","success":false}'), ("198.51.100.5", "a", False, "web"))
        self.assertIsNone(collect.parse_hook('[1]'))

    def test_tail_rotation(self):
        p = os.path.join(self.d, "t")
        def w(mode, s):
            with open(p, mode) as f: f.write(s)
        w("w", "old\n")
        t = collect.Tail(p)
        w("a", "a\nb")
        self.assertEqual(t.lines(), ["a"])
        real = t._read
        def grow():
            w("a", "x\n"); return real()
        t._read = grow
        self.assertEqual(t.lines(), ["bx"])
        t._read = real
        self.assertEqual(t.lines(), [])   # 讀取途中檔案變長，不可從頭重讀
        w("a", "b")
        w("a", "c\n"); os.rename(p, p + ".1"); w("w", "d\n")
        self.assertEqual(t.lines(), ["bc", "d"]); t.f.close()

    # 偵測
    def test_spray_single(self):
        out = self.feed(self.det.auth, [(i, "198.51.100.5", f"u{i}", False) for i in range(4)])
        self.assertEqual(out, [])
        self.assertEqual(rules(self.det.auth(5, "198.51.100.5", "u9", False)), ["spray_single"])
        self.assertEqual(self.det.auth(6, "198.51.100.5", "u10", False), [])  # 冷卻

    def test_bruteforce_and_guard(self):
        out = self.feed(self.det.auth, [(i, "198.51.100.5", "bob", False) for i in range(10)])
        self.assertEqual(rules(out), ["lockout_guard", "lockout_guard", "bruteforce"])
        self.assertEqual([d["action"] for d in out[:2]], ["hold", "temp_ban"])
        self.assertEqual(out[0]["ts"], 2)

    def test_distributed(self):
        out = self.feed(self.det.auth, [(i, f"198.51.100.{10 + i % 5}", f"u{i}", False) for i in range(15)])
        self.assertEqual(len([d for d in out if d["src"]]), 5)
        self.assertNotIn("account_guard", rules(out))
        self.assertIn(["block_subnet", "198.51.100.0/24"], [p for d in out for p in d["proposals"]])

    def test_success_after(self):
        self.feed(self.det.auth, [(i, "198.51.100.5", "alice", False) for i in range(3)])
        out = self.det.auth(10, "198.51.100.6", "alice", True)
        self.assertEqual(out[0]["proposals"], [["lock_account", "alice"]])
        self.assertEqual(self.det.auth(10, "198.51.100.7", "carol", True), [])

    def test_portscan(self):
        self.assertEqual(self.feed(self.det.syn, [(i, "198.51.100.5", 80) for i in range(50)]), [])
        self.assertEqual(rules(self.feed(self.det.syn, [(i, "198.51.100.6", 1000 + i) for i in range(15)])), ["portscan"])

    def test_web(self):
        out = self.feed(self.det.web, [(i * 0.5, "198.51.100.5", f"/x{i}", 404) for i in range(25)])
        self.assertEqual([d["action"] for d in out], ["rate_limit", "temp_ban"])
        out = self.feed(self.det.web, [(i, "198.51.100.6", p, 200) for i, p in enumerate(["/.env", "/a/%2e%2e/%2e%2e/b", "/.GIT/config"])])
        self.assertEqual(rules(out), ["web_probe"])

    def test_tempo(self):
        out = self.feed(self.det.web, [(i * 0.05, "198.51.100.5", "/", 200, True) for i in range(100)])
        self.assertEqual(sorted(rules(out)), ["tempo_fast", "tempo_regular"])
        self.assertTrue(all(d["heuristic"] for d in out))
        rnd, t, ev = random.Random(1), 0, []
        for _ in range(100):
            t += rnd.uniform(0.2, 8); ev.append((t, "198.51.100.6", "/", 200, True))
        self.assertEqual(self.feed(self.det.web, ev), [])
        self.assertEqual(self.feed(self.det.web, [(0, "198.51.100.7", "/a.png", 200) for _ in range(200)]), [])

    def test_host(self):
        self.assertEqual(rules(self.det.proc(0, 500, 77, "www-data", "bash", ["bash", "run.sh"])), ["web_spawn"])
        self.assertEqual(self.det.proc(0, 501, 77, "alice", "bash", ["bash"]), [])
        self.assertEqual(rules(self.det.proc(0, 502, 77, "alice", "ssh", ["ssh", "-fNR", "9000:x:22", "h"])), ["tunnel"])
        self.assertEqual(self.det.proc(0, 503, 77, "alice", "ssh", ["ssh", "-i", "k", "host"]), [])
        self.assertEqual(rules(self.det.proc(0, 504, 77, "alice", "chisel", ["chisel"])), ["tunnel"])
        self.assertEqual(self.det.proc(0, 505, 77, "alice", "scoreboard", ["scoreboard"]), [])
        self.assertEqual(rules(self.det.outbound(0, "www-data", "203.0.113.5", 443)), ["web_outbound"])
        self.assertEqual(self.det.outbound(0, "www-data", "127.0.0.1", 3306), [])
        self.assertEqual(rules(self.det.newfile(0, "/var/www/a.php.jpg", "www-data")), ["webshell_file"])
        self.assertEqual(self.det.newfile(0, "/var/www/a.html"), [])
        self.assertNotIn("hunter2", redact("x --token hunter2 --password=hunter2 http://u:hunter2@h"))

    def test_allowlisted_ignored(self):
        self.assertEqual(self.feed(self.det.syn, [(i, "192.0.2.250", i) for i in range(50)]), [])

    # 閘門
    def test_auto_cannot_do_high_risk(self):
        self.assertFalse(self.g.auto("perm_ban", "198.51.100.5", 0))
        self.assertFalse(self.g.auto("temp_ban", "192.0.2.250", 0))
        self.assertFalse(self.g.auto("temp_ban", "192.0.2.1", 0))
        self.assertEqual(self.fw.sets["ban"], {})

    def test_safety(self):
        for a, t in [("block_subnet", "192.0.2.0/24"), ("block_subnet", "10.0.0.0/8"), ("lock_account", "root"),
                     ("lock_account", "boss"), ("lock_account", "sudoer"), ("cut_egress", "alice"), ("kill_process", "1@1"),
                     ("perm_ban", "1.2.3.4; flush ruleset")]:
            with self.assertRaises(Refused):
                self.g.check(a, t)

    def test_approval_exact(self):
        for mutate in (lambda s: s + " ", lambda s: s.upper().replace("批准", "approve"), lambda s: "yes"):
            rid = self.g.request("perm_ban", "198.51.100.5", "r")
            self.assertFalse(self.g.decide(rid, True, mutate(self.g.pending[rid]["phrase"]))["ok"])
        self.assertEqual(self.fw.sets["perm"], {})
        rid = self.g.request("perm_ban", "198.51.100.5", "r")
        self.assertEqual(rid, self.g.request("perm_ban", "198.51.100.5", "r"))
        self.assertTrue(self.g.decide(rid, True, self.g.pending[rid]["phrase"])["ok"])
        self.assertIn("198.51.100.5/32", self.fw.sets["perm"])
        self.assertFalse(self.g.decide(rid, True, "again")["ok"])
        self.assertTrue(self.g.release("198.51.100.5")["ok"])
        self.assertEqual(self.fw.sets["perm"], {})

    def test_deny_expire_recheck(self):
        rid = self.g.request("kill_process", "500@77", "r")
        self.g.decide(rid, False)
        rid = self.g.request("kill_process", "500@77", "r"); ph = self.g.pending[rid]["phrase"]
        self.now += 4000
        self.assertFalse(self.g.decide(rid, True, ph)["ok"])
        rid = self.g.request("kill_process", "500@77", "r"); ph = self.g.pending[rid]["phrase"]
        self.host.procs[500] = 99
        self.assertFalse(self.g.decide(rid, True, ph)["ok"])
        self.assertEqual(self.host.killed, [])

    def test_lock_release_replay(self):
        rid = self.g.request("lock_account", "alice", "r"); self.g.decide(rid, True, self.g.pending[rid]["phrase"])
        self.g.auto("temp_ban", "198.51.100.5", 0)
        self.fw = NullFirewall(); g2 = self.gate()
        self.assertIn("alice", g2.locks); self.assertIn("198.51.100.5", self.fw.sets["ban"])
        g2.release("alice"); self.assertEqual(self.host.locked, {})

    def test_monitor_no_side_effect(self):
        g = self.gate(mode="monitor")
        rid = g.request("kill_process", "500@77", "r")
        self.assertTrue(g.decide(rid, True, g.pending[rid]["phrase"])["ok"])
        self.assertEqual(self.host.killed, [])

    def test_budget_and_escalation(self):
        for _ in range(3):
            self.g.auto("temp_ban", "198.51.100.5", 0); self.now += 1000
        self.assertEqual([p["action"] for p in self.g.pending.values()], ["perm_ban"])
        n = sum(self.g.auto("temp_ban", f"198.51.100.{i + 10}", 0) for i in range(70))
        self.assertEqual(n, 60)

    # 紀錄與綁定
    def test_log_tamper(self):
        for i in range(3):
            self.log.write("e", i=i)
        self.log.close()
        p = Path(self.d, "log.jsonl"); good = p.read_bytes()
        self.assertEqual(len(AuditLog(self.d, create=False).rows()), 3)
        lines = good.splitlines(True)
        for bad in (good.replace(b'"i": 1', b'"i": 9'), lines[0] + lines[2], lines[0] + lines[1], good[:-5]):
            p.write_bytes(bad)
            with self.assertRaises(LogError):
                AuditLog(self.d, create=False)

    def test_binding(self):
        self.assertEqual(integrity.check(), [])
        root = Path(self.d, "r")
        for f in integrity.bound_files() + ["CONSTITUTION.md"]:
            (root / f).parent.mkdir(parents=True, exist_ok=True); shutil.copy(config.ROOT / f, root / f)
        pin = Path(self.d, "pin"); pin.write_text(integrity.sha(root / "CONSTITUTION.md"))
        self.assertEqual(integrity.check(root, pin), [])
        with open(root / "CONSTITUTION.md", "a") as f: f.write("x")
        self.assertEqual(len(integrity.check(root, pin)), 1)
        with open(root / "charter_shield/gate.py", "a") as f: f.write("#")
        (root / "charter_shield/extra.py").write_text("")
        self.assertEqual(len(integrity.check(root, pin)), 3)


if __name__ == "__main__":
    unittest.main()
