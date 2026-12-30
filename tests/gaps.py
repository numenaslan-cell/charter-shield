#!/usr/bin/env python3
"""用預設門檻、以模擬時鐘直接餵偵測器，量出規則的邊界。不經過網路。"""
import random, sys
from pathlib import Path
# 可傳入另一版的目錄，用同一組情境比較新舊版
sys.path.insert(0, sys.argv[1] if len(sys.argv) > 1 else str(Path(__file__).resolve().parent.parent))
from charter_shield import config
from charter_shield.detect import Detector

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

print("--- 0.2.0 新增情境 ---")
show("單一帳號猜密碼，每 1800 秒一次", run("auth", [(i * 1800, S, "bob", False) for i in range(20)]), 20)
show("單一帳號猜密碼，每 2400 秒一次", run("auth", [(i * 2400, S, "bob", False) for i in range(20)]), 20)
show("連接埠掃描，每 60 秒一個埠", run("syn", [(i * 60, S, 1000 + i) for i in range(100)]), 100)
show("連接埠掃描，每 120 秒一個埠", run("syn", [(i * 120, S, 1000 + i) for i in range(100)]), 100)
show("404 掃描，每 30 秒一次", run("web", [(i * 30, S, f"/m{i}", 404) for i in range(100)]), 100)
show("404 掃描，每 90 秒一次", run("web", [(i * 90, S, f"/m{i}", 404) for i in range(100)]), 100)
for j in (0.5, 0.9):
    rnd, t, ev = random.Random(3), 0.0, []
    for _ in range(400):
        t += 1 * rnd.uniform(1 - j, 1 + j); ev.append((t, S, "/", 200, True))
    show(f"節奏 1 秒 ±{int(j * 100)}% 抖動", run("web", ev), 400)
rnd, t, ev = random.Random(3), 0.0, []
for _ in range(400):
    t += rnd.expovariate(1.0); ev.append((t, S, "/", 200, True))
show("完全隨機間隔（指數分布，平均 1 秒）", run("web", ev), 400)
print("--- 誤判檢查（合成的正常流量）---")
show("同一壞連結重複 404 共 40 次", run("web", [(i * 1.3 + (i % 4), S, "/broken", 404) for i in range(40)]), 40)
show("真人瀏覽：每 20–60 秒開一頁，每頁 4 個請求", run("web", [(p * 40 + (p % 3) * 9 + k * 0.3, S, f"/p{k}", 200, True) for p in range(20) for k in range(4)]), 80)
ev = []
for day in range(3):
    ev += [(day * 86400 + k * 20, S, "bob", False) for k in range(2)] + [(day * 86400 + 60, S, "bob", True)]
show("每天打錯 2 次後登入成功，連續 3 天", run("auth", ev), 9)
show("健康檢查每 1 秒一次", run("web", [(float(i), S, "/health", 200, True) for i in range(300)]), 300)
print("--- 0.3.0 新增情境 ---")
show("單一帳號猜密碼，每 7200 秒一次", run("auth", [(i * 7200, S, "bob", False) for i in range(20)]), 20)
show("單一帳號猜密碼，每 72000 秒一次", run("auth", [(i * 72000, S, "bob", False) for i in range(20)]), 20)
show("誤判檢查：存錯密碼的用戶端每小時失敗 1 次且從未成功", run("auth", [(i * 3600, S, "bob", False) for i in range(24)]), 24)
