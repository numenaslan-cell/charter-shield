#!/usr/bin/env python3
"""0.4 前後比較（模擬時鐘，不經網路）。「前」為關閉 0.4 新機制。"""
import hashlib, random, sys, tempfile
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from charter_shield import config, daemon
from charter_shield.auditlog import AuditLog
from charter_shield.daemon import Daemon
from charter_shield.detect import Detector
from charter_shield.firewall import NullFirewall
from charter_shield.gate import Gate


class H:
    def local_ips(self): return []


OFF = {"shielding": {k: {"enabled": False} for k in ("storm", "budget", "ssh_strict", "stale")}}


def mk(d, over):
    cfg = config.build({"admin_allowlist": ["192.0.2.250"], **over})
    m = Daemon.__new__(Daemon); m.now = [0.0]
    m.cfg, m.det, m.log = cfg, Detector(cfg), AuditLog(d)
    m.gate = Gate(cfg, m.log, NullFirewall(), H(), clock=lambda: m.now[0])
    m.counts, m.recent_files, m.pam_seen, m.warned = {}, [], {}, {}
    class Clock:
        time = staticmethod(lambda: m.now[0])
    daemon.time = Clock
    return m


def att(m, ip, u, pw, svc):
    q = {"ip": ip, "user": u, "ok": False, "svc": svc, "device": "", "pwfp": hashlib.sha256(pw.encode()).hexdigest()}
    if not m.hook("check", q)["allow"]:
        return 0
    m.hook("report", q); return 1


def bot(users, gap, n=500):
    def f(m):
        r = random.Random(5); tot = 0
        for i in range(n):
            m.now[0] = i * gap
            tot += att(m, f"10.{r.randrange(256)}.{r.randrange(256)}.{r.randrange(1, 255)}", f"u{i % users}", "p", "ssh")
        return f"放行 {tot}/{n}"
    return f


def slow(same, gap):
    def f(m):
        for i in range(30):
            m.now[0] = i * gap
            att(m, "198.51.100.5", "bob" if same else f"u{i}", "old" if same else f"g{i}", "web")
            if m.gate.bans:
                return f"第 {i + 1} 次封鎖"
        return "不封鎖"
    return f


def dist_slow(m):
    tot = 0
    for i in range(48):
        m.now[0] = i * 1800.0
        tot += att(m, f"198.51.100.{i + 1}", "bob", f"g{i}", "web")
    return f"放行 {tot}/48"


for name, f in (("SSH 殭屍網路，每秒 1 次、每次新 IP、輪打 100 帳號", bot(100, 1.0)),
                ("SSH 殭屍網路，每 100 秒 1 次、輪打 100 帳號", bot(100, 100.0, 200)),
                ("同一帳號每 30 分鐘換一個 IP 猜 1 次，共 24 小時", dist_slow),
                ("存錯同一密碼的用戶端，每小時 1 次", slow(True, 3600.0)),
                ("每次換密碼與帳號的猜測，每 40 分鐘 1 次", slow(False, 2400.0))):
    out = []
    for over in (OFF, {}):
        with tempfile.TemporaryDirectory() as d:
            m = mk(d, over); out.append(f(m)); m.log.close()
    print(f"{name}：前 {out[0]}｜後 {out[1]}")
