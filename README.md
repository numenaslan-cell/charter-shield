# 憲盾 Charter Shield v0.4.1

[English](README.en.md)

在 Linux 伺服器上偵測並阻擋自動化、AI 代理驅動的攻擊：高速掃描、密碼噴灑、暴力破解、漏洞探測與入侵後的異常行為。沿用 [Messiahs](https://github.com/numenaslan-cell/Messiahs)（AI憲法）的三個骨架：規則文件與程式碼以 SHA-256 綁定、高風險動作經人工批准閘門、HMAC 串鏈紀錄。

發起與構想：陳嗣傑 Messiah D（GitHub @numenaslan-cell）。AI 協助實作。

## 現況

> 這是原型。只在一台 Debian 13 測試 VM 上由開發方自行測試，沒有獨立檢驗，也沒有在真實流量上量過誤判率。請先用監看模式。

- 規約條文是草案，尚待發起人審定。
- 節奏類規則是啟發式判斷，不能證明對方是 AI 代理。
- 測試結果見 [TEST_REPORT.md](TEST_REPORT.md)，程式審查與未修正項目見 [REVIEW.md](REVIEW.md)。

## 架構

```
sshd(journald/auth.log) ─┐
nginx/apache access.log ─┤
登入掛勾(socket/JSONL) ──┼→ 偵測規則 → 處置閘門 ─┬→ 自動：記錄／限速／暫時封鎖（nftables）
TCP SYN 擷取 ────────────┤                       └→ 待審：人工逐字確認後才執行
程序啟動／對外連線／新檔 ─┘                              ↓
                                                  HMAC 串鏈紀錄
```

| 檔案 | 用途 |
|---|---|
| CONSTITUTION.md | 守門規約與程式雜湊表 |
| APPENDIX-6BIT.md | 六位元附則（改寫自 Messiahs 附則，© 2026 陳嗣傑） |
| charter_shield/policy.py | 分散式攻擊模式、失敗預算、舊密碼辨識 |
| charter_shield/attrib.py | fanotify 與程序譜系歸屬 |
| examples/ | Python、Node、PHP 登入中介層範例 |
| charter_shield/lights.py | 燈號、遮罩、累犯、加倍 |
| charter_shield/hooks.py | auth_request 服務與誘餌內容 |
| deploy/ | PAM 輔助程式、nginx 片段、systemd 單元 |
| config/default.json | 預設門檻與處置 |
| charter_shield/collect.py | 事件來源 |
| charter_shield/detect.py | 偵測規則 |
| charter_shield/signatures.py | 外部偵測特徵與出處 |
| charter_shield/gate.py | 分級處置與審批 |
| charter_shield/firewall.py | nftables（只用 `inet charter_shield` 與 `inet charter_shield_egress`） |
| charter_shield/auditlog.py | HMAC 紀錄 |
| charter_shield/daemon.py, cli.py | 常駐程式與指令 |
| sim/ | 測試環境與無害模擬器 |
| REVIEW.md | 程式審查紀錄 |

## 快速開始（先監看）

需要 Debian 12 以上、systemd、Python 3.11+、nftables。

```
sudo ./install.sh install --allow <你的管理 IP> --admin <你的帳號> --monitor
sudo charter-shield events            # 觀察一段時間，確認沒有誤判
sudoedit /etc/charter-shield/config.json   # 把 mode 改成 enforce
sudo systemctl restart charter-shield
```

`/etc/charter-shield/config.json` 只寫要覆寫的項目，可覆寫的鍵見 `config/default.json`。

## 指令

```
charter-shield status [--json]
charter-shield doctor
charter-shield verify-log [--anchor N:MAC]
charter-shield events [-n 20] [--event detection]
charter-shield approve <id> [--confirm "批准 <id> <目標>"]
charter-shield deny <id>
charter-shield unban <IP|網段|帳號>
charter-shield lights <IP|acct:帳號> [--json]
charter-shield waive <IP|acct:帳號> <all|bit1..bit6|紀錄編號> --reason "理由"
charter-shield request <perm_ban|block_subnet|kill_process|lock_account|cut_egress|purge> <目標>
charter-shield request <egress_on|egress_off> <帳號>
charter-shield request <egress_allow|egress_deny> <帳號>,<IP、網段或網域>
charter-shield egress-learn [帳號]      # 查看學到的目的地；指定帳號則提出啟用審批
charter-shield report-login <ip> <user> <ok|fail> [--service web]
```

## 預設偵測規則

| 規則 | 門檻 | 自動 | 提出審批 |
|---|---|---|---|
| spray_single | 300 秒內同一來源 ≥5 個帳號，平均每帳號 ≤3 次 | 暫時封鎖 | |
| bruteforce | 300 秒內同一來源失敗 ≥10 次 | 暫時封鎖 | |
| slow_bruteforce | 漏桶超過 10（每 60 秒漏 1），或 6 小時內失敗 ≥12 次且未成功登入 | 暫時封鎖 | |
| lockout_guard | 900 秒內同一帳號失敗 ≥3 次（假設 5 次鎖帳號），且該來源 ≥2 次 | 暫停 120 秒，第 4 次暫時封鎖 | |
| spray_distributed | 600 秒內 ≥15 個帳號、≥3 個來源；失敗 ≥2 次的來源被封 | 暫時封鎖 | 同 /24 有 ≥3 個來源時封鎖網段 |
| spray_cadence | 600 秒內跨來源 ≥20 次、≥10 帳號、中位間隔 ≤2 秒 | 記錄 | |
| account_guard（限同步掛勾） | 同一帳號被 ≥2 個來源嘗試，或分散式噴灑期間被嘗試 | 600 秒內陌生來源合計只能再試 1 次 | |
| success_after_attack | 1800 秒內，可疑來源或失敗 ≥3 次的帳號登入成功 | 暫時封鎖 | 鎖定帳號（限 ssh） |
| portscan | 60 秒內 ≥15 個不同 TCP 埠 | 暫時封鎖 | |
| slow_portscan | 3600 秒內 ≥40 個不同埠 | 暫時封鎖 | |
| web_404 | 60 秒內相異的 404/403 路徑，10 個限速、25 個封鎖 | 限速→暫時封鎖 | |
| slow_web_404 | 3600 秒內 ≥60 個相異路徑 | 暫時封鎖 | |
| web_probe | 300 秒內 ≥3 個不同的探測或敏感路徑 | 暫時封鎖 | |
| agent_signature | ARTEX 的 User-Agent 或佔位路徑，1 次 | 暫時封鎖 | |
| tempo_fast（啟發式） | 10 秒內 ≥100 個非靜態請求 | 限速 | |
| tempo_regular（啟發式） | 連續 30 個間隔，變異係數 ≤0.1，平均 ≤10 秒 | 記錄 | |
| tempo_sustained（啟發式） | 120 秒內 ≥80% 的 5 秒區段有請求，每 10 秒請求量變異係數 ≤0.25 | 記錄 | |
| reverse_shell | 反彈 shell 命令列特徵，或 shell 輸入輸出接到 TCP | 記錄 | 終止程序 |
| web_spawn | 網頁帳號或網頁服務的子程序啟動 shell 或常見工具 | 記錄 | 終止程序、切斷對外連線 |
| web_outbound | 網頁帳號主動連往非本機位址 | 記錄 | 切斷對外連線 |
| tunnel | ssh -R、通道工具名稱、frp/nps 參數、命令列中的通道網域（ssh -L/-D 一般只記錄） | 記錄 | 終止程序 |
| ultra_slow | 7 天內累積失敗 ≥10 次、跨度超過 3 小時且未成功登入（計數跨重啟保存） | 暫時封鎖 | |
| forged_ua | 自稱 claims 裡的爬蟲但不在其網段（預設空） | 暫時封鎖 | |
| no_backoff | 被掛勾擋下 5 秒後，600 秒內仍重試 ≥10 次 | 記錄 | |
| robots | 600 秒內存取 disallow 路徑 ≥3 次（預設空） | 記錄 | |
| bad_protocol | 300 秒內 ≥5 個格式錯誤的請求 | 記錄 | |
| admin_probe | 600 秒內管理區 401/403 ≥5 次 | 記錄 | |
| trap_path | 碰到陷阱路徑 1 次 | 暫時封鎖（誘餌檔只記錄） | |
| honey_account | 嘗試登入誘餌帳號 1 次 | 暫時封鎖 | |
| honey_cred | 使用誘餌憑證 1 次 | 暫時封鎖 | 永久封鎖 |
| webshell_file | 網站目錄新增腳本副檔名的檔案（每 30 秒比對） | 記錄 | 切斷對外連線 |

暫時封鎖 900 秒 × 2^(先前未豁免違規數)，上限 86400 秒；限速為每秒 5 條新連線（突發 10），持續 600 秒。同一 IP 24 小時內被封 3 次會提出永久封鎖。每分鐘最多自動封 60 個 IP。待審請求 1 小時後失效。

## 審批模型

- **自動**：記錄、限速、暫時封鎖、暫停登入、暫時保護帳號，最長 24 小時。
- **人工批准**：永久封鎖、封鎖網段、終止程序、鎖定帳號、切斷或變更連外管制、就地清理。設定檔不能把這些改成自動。
- 批准時要逐字輸入 `批准 <id> <目標>`。不符、拒絕或逾時都不執行。隱形字元與可能的同形字會顯示成跳脫碼。
- 提出與執行前各檢查一次：不封鎖白名單與本機，不鎖管理帳號，不終止核心系統程序。
- 解除處置（unban）可直接執行，但會記錄。

## 串接

- 登入掛勾：設定 `sources.login_hook_group`，應用程式對 `/run/charter-shield/hook.sock` 寫一行 `{"ip":"198.51.100.7","user":"amy","success":false,"service":"web"}`。也可以寫進 `sources.login_hook_files` 指定的檔案。
- 同步掛勾（建議）：驗證密碼前送 `{"op":"check","ip":"...","user":"..."}`，讀回 `{"allow":false,"reason":"..."}` 就拒絕；驗證後送 `{"op":"report","ip":"...","user":"...","success":false}` 並等回覆。範例見 sim/loginapp.py。
- 毫秒精度：在 nginx 的 log_format 最後加上 ` msec=$msec`。沒有的話，平均間隔不到 2 秒的節奏不判斷。
- 網站在 CDN 或反向代理後面時，本版不支援（會把代理的 IP 當成來源）。

- 裝置權杖：check 與 report 可附 `device`（應用程式發給已登入裝置的隨機值，至少 16 字元）。曾成功登入的裝置換 IP 後仍可通過帳號保護。只保存雜湊。
- 撤銷清單：`{"op":"revocations","ip":"127.0.0.1","user":""}` 回傳已批准清理的來源與帳號，由應用程式撤銷自己的工作階段與權杖。

## 六位元燈號

完整規則見 APPENDIX-6BIT.md。每個來源從 V=63 開始。

| 區域 | 必需位 | 遮罩 |
|---|---|---|
| web | 4 | 8 |
| login | 1、4 | 9 |
| admin | 4、6（另需當下已驗證） | 40 |

注意：燈號不會過期。誤判的來源即使暫時封鎖到期，掛勾仍會擋到管理者 waive 為止。waive 不會解除既有封鎖，需另用 unban。可設 `lights.enforce_masks=false` 只記錄不執行遮罩。

## PAM 與 nginx 掛勾

安裝程式不會自動改 PAM 或 nginx。

- SSH：依 `deploy/pam-sshd.snippet` 修改 `/etc/pam.d/sshd`，保留一條已登入的連線測試。只涵蓋密碼驗證；金鑰登入不經過這段。移除憲盾前要先還原。
- nginx：把 `deploy/nginx-shield-failopen.conf` 或 `failclosed.conf` 放進 server 區塊，`shield-trap.conf` 放到 `/etc/nginx/snippets/`。服務只聽 127.0.0.1:8899。nginx 看不到 POST 內容，所以帳號層級的保護仍需應用程式呼叫同步掛勾。
- `hooks.fail_mode`：預設 `open`（憲盾停止時放行，doctor 會警告），可改 `closed`。nginx 的行為由選用的片段決定，兩邊要一致。管理區片段一律 fail-closed。

## 連外允許清單

改寫自 Messiahs gate/egress.sh。預設關閉，每個變更都要審批：

```
charter-shield request egress_on www-data
charter-shield approve <id>
charter-shield request egress_allow www-data,203.0.113.10
```

啟用後該帳號只能連往清單內的位址與本機回送位址，回應外部連入不受影響。DNS 一律擋下，有 systemd-resolved 時需要 `acl` 套件。政策存在 HMAC 紀錄裡，daemon 停止後仍有效，開機時由 charter-shield-egress.service 還原。允許清單接受 IP、網段或網域。

## 誘餌

- 陷阱路徑 `deception.trap_paths`，隱藏連結範例 `deploy/hidden-link.html`。請把這些路徑加進 robots.txt 的 Disallow，以免誤傷守規矩的爬蟲。
- 誘餌帳號 `deception.honey_accounts`。本機真實存在的帳號會被排除；網頁應用程式裡若有同名帳號，憲盾無從得知，請自行確認。
- 誘餌憑證在 `deception.bait_path`，每台主機隨機產生。讀取誘餌檔只熄位4、不立即在防火牆封鎖，讓對方有機會拿來使用。
- 慢速回應 `deception.tarpit`（預設關）：亮燈數 ≤4 的來源，auth_request 延遲 3 秒，同時最多 20 個。

## 0.4 新增機制

設定都在 `shielding`。

- **分散式攻擊模式**（storm，預設只用於 SSH）：300 秒內 ≥5 個陌生來源對 ≥3 個帳號失敗，就暫停陌生來源的密碼登入 900 秒。已知來源、已驗證裝置與金鑰登入照常。陌生來源同時進行中的驗證最多 5 個。`unban ssh` 可提前解除，之後 900 秒內不會再自動進入。代價是攻擊者能讓從新地點用密碼登入的人暫時進不來。
- **帳號預算**（budget）：同一帳號 24 小時內來自陌生來源的失敗累計 8 次後，拒絕陌生來源。
- **SSH 嚴格模式**（ssh_strict）：陌生來源 900 秒內只能失敗 2 次，且一次只處理一個驗證。
- **SSH 連線限速**（ssh_meter）：nft 對每個來源的新 SSH 連線限每分鐘 6 條（突發 6）。金鑰連線也受限，自動化部署請調高或加入白名單。埠不是 22 時要改 `ports`。
- **建議設定**：`deploy/sshd-keys-only.conf`（只用金鑰）或 `deploy/sshd-mfa.conf`（金鑰加密碼）。

### 舊密碼用戶端與密碼指紋
PAM 的失敗分支以 `expose_authtok` 取得密碼，在輔助程式內立刻算 HMAC-SHA256，只把指紋交給 daemon。同一來源對同一帳號連續送出相同的錯誤密碼，第二次起視為舊密碼用戶端：每小時最多警示一次，不計次、不熄燈、不封鎖。
- 金鑰 `/var/lib/charter-shield/pwfp.key` 為 root 0600，權限不對就不計算。
- 指紋只在 daemon 記憶體，TTL 24 小時，重啟即消失，不寫入紀錄或磁碟。應用程式用自己的金鑰算指紋，只傳 `pwfp`。
- 風險：能同時取得金鑰與 daemon 記憶體的人（root）可離線比對弱密碼。不想讓輔助程式接觸密碼，就把片段中的 `expose_authtok` 與 `fp` 拿掉。
- 在嚴格模式下，SSH 陌生來源若在兩次失敗內用了不同密碼仍會被暫停。

### 共用 IP
應用程式在登入成功時發 `shield_dev` cookie，並透過 report 登記。已登記且自身無違規的裝置不受該 IP 的遮罩與封鎖影響；它自己違規就記在裝置上。預設防火牆封鎖仍會擋整個 IP；若所有對外服務都經過掛勾，可開 `shared.hook_only`。MFA 本身不足以豁免，因為攻擊者也可能有自己的帳號，所以以裝置為準。

### 保存期限（待決定）
`lights.retention` 預設關閉。啟用後，閒置超過 `days` 天的來源紀錄會被捨棄，效果等同燈號恢復。

### 連外學習與網域
憲盾會記錄網頁帳號連過的目的地。從監看模式切到 enforce 後，自動提出一筆 `egress_enable` 審批；批准後才啟用。網域項目每 300 秒重新解析，失敗時沿用舊值。本機常見代理與郵件埠、代查服務的 socket 與系統 D-Bus 一併擋下；網頁程式若需要 D-Bus 或本機寄信會受影響。

### 歸屬
fanotify 記錄寫入網站檔案的 pid、uid 與譜系。譜系能追到某條 SSH 連線時標為 `recorded`；經反向代理的網頁請求無法直接對應，仍標為 `inferred` 並附上記錄到的寫入者。寫入後立刻結束的短命程序可能來不及記錄。

### 應用程式整合
範例在 `examples/`。`hooks.callbacks` 填本機網址，清理獲准時會 POST 撤銷事件，標頭 `X-Shield-Signature` 是以 `/var/lib/charter-shield/callback.key` 計算的 HMAC-SHA256。請把該金鑰安全地交給應用程式。

## 限制

- 不支援位於 CDN 或反向代理後方的網站。
- 燈號預設不過期，誤判需人工 waive。
- 攻擊者可持續觸發分散式攻擊模式，擋住從新地點用密碼登入的人。管理者請備妥金鑰登入或主控台。
- IPv6 的偵測與封鎖以單一位址計。偽造來源的 SYN 可讓別人被暫時封鎖。
- 特徵與 User-Agent 可被改掉；慢於門檻的攻擊偵測不到。
- 拿到 root 的人可以停用憲盾或重寫紀錄。
- 只測過 Debian 13。

## 測試

```
python3 -m unittest discover -s tests
python3 tests/gaps.py
python3 tests/gaps_sync.py
python3 tests/gaps4.py
# 只在拋棄式 VM 內，需要 nginx：
ASHIELD_LAB=yes sudo -E python3 sim/e2e.py
ASHIELD_LAB=yes sudo -E python3 sim/e2e_v03.py
ASHIELD_LAB=yes sudo -E python3 sim/repro_drop.py   # 接在 e2e_v03 之後
ASHIELD_LAB=yes sudo -E python3 sim/e2e_v04.py      # 重開機後加 --after-reboot
```

改過程式後執行 `python3 tools/bind.py` 更新附錄雜湊。結果見 TEST_REPORT.md。

## 授權

程式碼 PolyForm Noncommercial 1.0.0（LICENSE）；CONSTITUTION.md 與 APPENDIX-6BIT.md 文字 CC BY-NC 4.0（LICENSE-TEXT.md）。© 2026 陳嗣傑 Messiah D

第三方內容依原授權，見 THIRD_PARTY_NOTICES.md。
