# 變更紀錄

## 0.2.0（2026-12-30）
- 產品定名憲盾 Charter Shield；程式與資料夾暫用 Agent Shield。
- 整合 ThreatDefence、CrowdSec Hub、Sigma、Falco、SecLists 的偵測內容，見 THIRD_PARTY_NOTICES.md。命中紀錄新增 source 欄位。
- 新規則：agent_signature、spray_cadence、account_guard、slow_bruteforce、slow_portscan、slow_web_404、tempo_sustained、reverse_shell。
- 新增同步登入掛勾（op=check / op=report）。
- 新自動處置：hold、guard_account。

### 門檻變更
| 項目 | 0.1.0 | 0.2.0 | 原因 |
|---|---|---|---|
| lockout_guard | 第 3 次失敗封 900 秒 | 第 3 次暫停 120 秒（同步掛勾只暫停登入），第 4 次才封 900 秒 | 降低打錯密碼的代價 |
| web_404 | 計算所有 404 | 只算相異、非靜態的 404/403 路徑 | 參考 CrowdSec，避免同一壞連結造成誤封 |
| web_probe | 重複同一路徑也累計 | 只算相異路徑；加入 38 個敏感檔後綴（限失敗回應） | 同上 |
| web_spawn | 只看帳號 | 加上父程序判斷與更多子程序 | 涵蓋其他帳號執行的網頁服務 |
| tunnel | npc 一律觸發 | npc 需帶連線參數 | 依 ThreatDefence 降低誤判 |

### 與 CrowdSec 對照（CrowdSec 為漏桶：超過容量才觸發）
| CrowdSec | 參數 | 本專案 | 決定 |
|---|---|---|---|
| ssh-bf | 容量 5，每 10 秒漏 1 | lockout_guard 3 次、bruteforce 10 次/300 秒 | 保留，已更早介入 |
| ssh-slow-bf | 容量 10，每 60 秒漏 1 | slow_bruteforce | 採用，另加 6 小時 12 次 |
| http-probing | 容量 10，每 10 秒漏 1 | 10 次限速、25 次封鎖/60 秒 | 門檻保留 |
| http-sensitive-files | 容量 4，每 5 秒漏 1 | 3 次/300 秒 | 保留較嚴的門檻 |
| iptables-scan-multi_ports | 容量 15，每 5 秒漏 1 | 15 個埠/60 秒 | 保留 |
| http-crawl-non_statics | 容量 40，每 0.5 秒漏 1 | 100 次/10 秒 | 保留 |

## 0.1.0（2026-12-30）
- 第一版原型。
