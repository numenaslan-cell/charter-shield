# 變更紀錄

## 0.6.0（2026-12-30）
- 新增受信任反向代理與 Cloudflare 支援（`charter_shield/proxy.py`）：只在 TCP 對端屬於 `proxy.trusted_proxies` 或 Cloudflare 公布網段時才採信 `CF-Connecting-IP`／`X-Forwarded-For`（取最右側非受信任位址）／`X-Real-IP`；忽略並記錄未受信任對端偽造的標頭，拒絕受信任對端的畸形標頭。
- 內建 Cloudflare IPv4/IPv6 網段快取與定期更新（`proxy-refresh` 指令），更新失敗時自動沿用上一份有效快取。
- 絕不於 nftables 封鎖受信任代理或 Cloudflare 節點；經代理連入的來源改在 nginx `auth_request` 掛勾層執行封鎖，並提供選用 Cloudflare Access Rules API（預設關閉，金鑰僅取自環境變數）。
- 新增 `deploy/nginx-proxy-realip.conf`、`deploy/nginx-shield-proxy.conf` 與 `doctor` 代理設定檢查。

## 0.5.0（2026-12-30）
- 硬體防線：doctor 檢查核心 lockdown、msr 模組封鎖與載入狀態、`/dev/cpu/*/msr`、CPU 廠牌與微碼、EDAC 修正錯誤計數；新增 `charter-shield hardware [--harden]`。
- ECC 修正錯誤暴增時寫入 `hardware_alert`；沒有 EDAC 時回報無法偵測。
- 載入 msr、開啟 `/dev/cpu/*/msr`、修改開機設定時，提出新的審批動作 `review_hardware`，並熄滅歸屬主體的附則位 4。
- `hardware --harden --lockdown` 可選擇在 grub 開機參數加入 lockdown=integrity（預設不做）；doctor 提示這個選項。
- doctor：sshd 未啟用密碼登入時，分散式攻擊模式的提醒改為 PASS；fail-open 警告附上改為 closed 的方法。
- 選用的「可疑程序」監看（預設關閉）：以 perf 硬體計數器觀察每個程序的快取未命中，持續偏高時只寫入 `hardware_warn`，不扣燈號、不處置；沒有 PMU 時回報無法偵測。未在真實硬體上實測。
- 中英文 README 加上 CI 徽章，並新增硬體與 root 權限前提的限制說明。
- CONSTITUTION.md 新增第十六條草案。

## 0.4.1（2026-12-30）
- 首次公開。指令、套件、路徑、服務與 nft 表改名為 charter-shield／charter_shield；`agent-shield` 保留為指令別名。舊版需先移除。
- 依程式審查強化權限、解析、隔離、審批顯示、PAM、資源上限、時鐘與復原，並改善效能。詳見 REVIEW.md。
- 行為變更：偵測器最多占用 18 格待審；手動解除 storm 後一個週期內不再進入；重疊的永久封鎖會被拒絕；隔離改為複製後移除。
- 新增英文說明與 CI。

## 0.4.0（2026-12-30）
- 分散式攻擊模式、帳號失敗預算、SSH 陌生來源嚴格模式、nft SSH 連線限速、只用金鑰的建議設定。
- 以記憶體內的 HMAC 密碼指紋辨識舊密碼用戶端。PAM 片段改用 expose_authtok。
- 共用 IP 下以已驗證裝置區分；選用的保存期限（預設關閉）。
- 連外學習模式與 egress_enable 審批、網域項目、更多本機旁路封鎖。
- fanotify 與程序譜系歸屬，清理清單標明 recorded 或 inferred。
- 撤銷回呼與 Python、Node、PHP 中介層範例。
- CONSTITUTION.md 新增第十二至十五條草案。
- 行為變更：陌生 SSH 來源預設只能失敗 2 次；22 埠預設限速。

## 0.3.0（2026-12-30）
- 六位元燈號（改寫自 Messiahs 附則，© 2026 陳嗣傑）：必需位遮罩、累犯、封鎖加倍（上限 24 小時）、V=0 就地清理審批。新增 `lights`、`waive` 指令。APPENDIX-6BIT.md 以雜湊綁入 CONSTITUTION.md。
- sshd 的 pam_exec 掛勾與 nginx auth_request 服務；fail-open（預設）／fail-closed。
- 網頁服務帳號的連外允許清單，變更須審批，開機自動還原。
- 誘餌：陷阱路徑、隱藏連結、誘餌帳號、誘餌憑證、可選的慢速回應。
- 新規則：ultra_slow、forged_ua、no_backoff、robots、bad_protocol、admin_probe、trap_path、honey_account、honey_cred。
- 已知登入來源跨重啟保存；同步掛勾支援裝置權杖。
- 新審批動作：purge、egress_on、egress_off、egress_allow、egress_deny。
- 修正停止服務時 nft 子程序被一併終止而異常結束的問題；帳號保護已用掉的次數跨重啟保存。
- 行為變更：暫時封鎖會隨違規次數加倍；熄燈造成的存取限制不會自動到期；hook.sock 一律建立（未設群組時僅 root 可用）。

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
