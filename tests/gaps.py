#!/usr/bin/env python3
"""用預設門檻、以模擬時鐘直接餵偵測器，量出規則的邊界。不經過網路。"""
import random, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from shield import config
from shield.detect import Detector

cfg = config.build({"admin_allowlist": ["192.0.2.250"]})


def run(kind, events):
    d, out = Detector(cfg), []
    for i, e in enumerate(events):
        for x in getattr(d, kind)(*e):
            out.append((i + 1, x))
    return out


def show(name, out, total):
    bans = [i for i, x in out if x["src"] and x["action"] == "temp_ban"]
    seen = sorted({x["rule"] for _, x in out})
    print(f"{name}: 事件 {total}｜觸發規則 {','.join(seen) or '無'}｜首次封鎖於第 {bans[0] if bans else '-'} 個事件｜被封來源 {len({x['src'] for _, x in out if x['src'] and x['action'] == 'temp_ban'})}")


S = "198.51.100.9"
for gap in (30, 60, 75, 90, 300):
    show(f"單一來源噴灑，每 {gap} 秒一個帳號", run("auth", [(i * gap, S, f"u{i}", False) for i in range(100)]), 100)
for gap in (300, 450, 600):
    show(f"單一帳號猜密碼，每 {gap} 秒一次", run("auth", [(i * gap, S, "bob", False) for i in range(20)]), 20)
for gap in (2, 4, 5, 10):
    show(f"連接埠掃描，每 {gap} 秒一個埠", run("syn", [(i * gap, S, 1000 + i) for i in range(200)]), 200)
for gap in (2, 3, 7):
    show(f"404 掃描，每 {gap} 秒一次", run("web", [(i * gap, S, f"/m{i}", 404) for i in range(200)]), 200)
show("未知探測路徑且回 200，每秒一次", run("web", [(i * 1.0 + (i % 3) * 0.4, S, f"/api/v{i}/export", 200, True) for i in range(200)]), 200)
for j in (0.05, 0.15, 0.2, 0.3):
    rnd, t, ev = random.Random(3), 0.0, []
    for _ in range(200):
        t += 2 * rnd.uniform(1 - j, 1 + j); ev.append((t, S, "/", 200, True))
    show(f"節奏 2 秒 ±{int(j * 100)}% 抖動", run("web", ev), 200)
show("節奏 0.5 秒但只有秒級時間戳", run("web", [(float(int(i * 0.5)), S, "/", 200, False) for i in range(200)]), 200)
rnd = random.Random(5)
bot = [(i * 1.0, f"10.{rnd.randrange(256)}.{rnd.randrange(256)}.{rnd.randrange(1, 255)}", f"u{i % 100}", False) for i in range(500)]
show("殭屍網路：500 次、每次不同 IP、輪流打 100 個帳號", run("auth", bot), 500)
show("殭屍網路：500 次、每次不同 IP、打同一帳號", run("auth", [(t, s, "bob", False) for t, s, _, _ in bot]), 500)
