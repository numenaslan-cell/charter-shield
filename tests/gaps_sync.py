#!/usr/bin/env python3
"""同步登入掛勾下的殭屍網路情境（模擬時鐘，不經網路）。"""
import random, sys, tempfile
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from charter_shield import config
from charter_shield.auditlog import AuditLog
from charter_shield.detect import Detector
from charter_shield.firewall import NullFirewall
from charter_shield.gate import Gate


class H:
    def local_ips(self): return []


cfg = config.build({"admin_allowlist": ["192.0.2.250"]})
for name, users in (("輪流打 100 個帳號", 100), ("打同一帳號", 1)):
    with tempfile.TemporaryDirectory() as d:
        now = [0.0]; log = AuditLog(d); det = Detector(cfg)
        g = Gate(cfg, log, NullFirewall(), H(), clock=lambda: now[0])
        rnd, passed, per = random.Random(5), 0, {}
        for i in range(500):
            now[0] = float(i)
            ip, u = f"10.{rnd.randrange(256)}.{rnd.randrange(256)}.{rnd.randrange(1, 255)}", f"u{i % users}"
            if g.login_check(ip, u)[0]:
                passed += 1; per[u] = per.get(u, 0) + 1
                g.login_done(ip, u, False, False)
                g.handle_all(det.auth(now[0], ip, u, False, "web", sync=True))
        print(f"同步掛勾，殭屍網路 500 次、每次不同 IP、{name}：放行 {passed} 次｜單一帳號最多 {max(per.values())} 次")
        log.close()
