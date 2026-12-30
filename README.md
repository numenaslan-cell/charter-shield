# 憲盾 Charter Shield v0.5.0

[![CI](https://github.com/numenaslan-cell/charter-shield/actions/workflows/ci.yml/badge.svg)](https://github.com/numenaslan-cell/charter-shield/actions/workflows/ci.yml)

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
charter-shield hardware [--harden [--lockdown]]   # 硬體防線檢查；--harden 封鎖 msr 模組；--lockdown 另在 grub 加入 lockdown=integrity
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
- 網站在 CDN 或反向代理後方時，請啟用 `proxy` 設定（指定 `trusted_proxies` 或 `proxy.cloudflare.enabled`）並搭配 `deploy/nginx-proxy-realip.conf` 與 `deploy/nginx-shield-proxy.conf`。憲盾只在 TCP 對端屬於受信任代理或 Cloudflare 網段時才採信 `CF-Connecting-IP`／`X-Forwarded-For`（取最右側非受信任位址）／`X-Real-IP`，絕不在防火牆封鎖代理節點，改於 nginx 掛勾層（及選用的 Cloudflare API）封鎖真實來源。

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

## 0.5 硬體防線

- `doctor` 會檢查：核心 lockdown 狀態、msr 模組是否以 modprobe.d 封鎖、msr 是否已載入或編進核心、`/dev/cpu/*/msr` 是否存在、CPU 廠牌與微碼版本、Plundervolt（INTEL-SA-00289）緩解是否能確認、EDAC 修正錯誤計數是否可讀。資訊不足時回報「無法判定」或「無法偵測」。
- `charter-shield hardware --harden` 寫入 `/etc/modprobe.d/charter-shield-msr.conf`，下次開機起不載入 msr。不覆蓋既有檔案。預設不修改開機設定；加上 `--lockdown` 才會寫入 `/etc/default/grub.d/zz-charter-shield-lockdown.cfg` 並執行 `update-grub`，重新開機後啟用 lockdown=integrity，這項變更會被硬體防線記錄並提出審批。msr 編進核心時封鎖無效。
- Plundervolt 的緩解是 BIOS 在開機時鎖住電壓介面，Linux 沒有不讀 MSR 就能確認的方法，所以即使在實體 Intel 主機上也回報「無法判定」；虛擬機內看到的微碼由宿主提供，同樣無法判定。
- ECC 修正錯誤在 `hardware.edac_window_seconds` 內增加達 `hardware.edac_spike_threshold` 次時，寫入 HMAC 紀錄 `hardware_alert`。
- 載入 msr 模組、開啟 `/dev/cpu/*/msr`、修改開機設定（`/etc/default/grub`、`/etc/default/grub.d`、`/boot/grub/grub.cfg`、`/boot/grub2/grub.cfg`、`/etc/kernel/cmdline`）時，提出 `review_hardware` 審批（批准只表示已知悉，不變更系統），並把歸屬主體的附則位 4「不越界」熄滅。主體是程序所屬 SSH 連線的來源 IP；找不到時記為 `proc:PID@啟動時間`，沒有程序紀錄時記為 `local:unknown`。
- 修改開機設定以 fanotify 監看，可記下寫入的程序。實測這台 Debian 13 核心的 fanotify 不會對 `/dev/cpu/*/msr` 這類字元裝置送出開啟事件，所以改為每 `hardware.poll_seconds` 秒掃描 `/proc/*/fd`，找出開著 MSR 裝置的程序；開啟時間短於輪詢間隔的可能漏掉。載入 msr 模組由程序執行事件與 `/sys/module/msr` 狀態判斷；`modprobe -r` 卸載不算。看不到程序時主體記為 `local:unknown`。
- 來自管理者白名單或本機位址的 SSH 連線不扣該位址的燈號，改記在程序上，避免把管理者鎖在外面。合法的系統更新也會修改開機設定，需人工判斷。
- 選用的「可疑程序」監看（預設關閉，`hardware.perfmon.enabled`）：以 `perf_event_open` 讀取每個程序的硬體快取未命中與快取參照計數，連續 `samples` 次取樣同時超過 `min_misses_per_sec` 與 `min_miss_ratio` 時，寫入 HMAC 紀錄 `hardware_warn`。只記錄、亮警告，不扣燈號、不提出審批、不做任何自動處置。沒有 PMU（常見於虛擬機與雲端主機）時，啟動時寫入 `hardware_warn` 並註明「無法偵測」，doctor 也會這樣回報。
- 可疑程序監看的限制：只看快取未命中，會把吃記憶體的正常程式誤判為可疑；門檻調高可減少誤報，但較慢的攻擊會漏掉。只反覆敲同一個位置的攻擊手法可以躲過這類以計數器為基礎的偵測（參見 FlipShield，DRAMSec 2026；ANVIL，ASPLOS 2016）。預設門檻未經校正。本功能只以假的計數器資料做過單元測試，**未在真實硬體上實測**。

## 限制

- **v0.7.0 強化與移轉**：nginx `auth_request` 建議改用 Unix socket（`/run/charter-shield/auth.sock`，見 `deploy/nginx-shield-unix.conf`）並將 `hooks.http_listen` 設為空字串；IPv6 預設以 `/64` 彙總與封鎖；純 SYN 掃描只套用限速不封鎖（防偽造 SYN 嫁禍）；支援 HMAC 跨檔輪替、每台安裝門檻隨機偏移（`jitter.enabled`）、審批防淹沒與 `charter-shield harden --ssh-keys-only`（關閉密碼登入後，分散式攻擊模式的密碼鎖定即不適用）。

- 位於 CDN 或反向代理後方的網站需啟用 `proxy` 與 nginx `auth_request` 掛勾才能封鎖真實來源（SSH 與連接埠掃描仍以直接 TCP 對端為準）；選用的 Cloudflare API 封鎖預設關閉、金鑰僅取自環境變數，且僅以本機模擬伺服器驗證，未對真實 Cloudflare 帳號實測。
- 燈號預設不過期，誤判需人工 waive。
- 攻擊者可持續觸發分散式攻擊模式，擋住從新地點用密碼登入的人。管理者請備妥金鑰登入或主控台。
- IPv6 預設以 `/64` 彙總與封鎖；同一 `/64` 內的其他位址會一起被影響。未完成 TCP 握手、也未出現在應用程式紀錄的純 SYN 掃描只限速、不封鎖，但已完成握手的來源仍可能被封鎖。
- 權限拆分預設關閉，daemon 仍以單一 root 行程執行。`ProtectSystem=strict` 的可寫路徑不含整棵 `/etc`；帳號鎖定改為原地改寫 `/etc/shadow` 的到期欄位，若寫入中途當機，該檔可能不完整。`audit.keep_files` 會保存，但輪替後的舊紀錄檔不會自動刪除，以免 HMAC 串鏈無法驗證。jitter 預設關閉。
- 特徵與 User-Agent 可被改掉；慢於門檻的攻擊偵測不到。
- 拿到 root 的人可以停用憲盾或重寫紀錄。
- 只測過 Debian 13。

### 硬體與 root 權限的前提

憲盾和 Messiahs 一樣，前提是這台主機的硬體與作業系統可信。

- 實體接觸：能拿到機器、拆開並改動硬體的人，軟體擋不住。例如 2022 年 Black Hat 發表的 Starlink 用戶終端研究（[KULeuven-COSIC/Starlink-FI](https://github.com/KULeuven-COSIC/Starlink-FI)），是在研究者自己持有的終端上焊接晶片、以電壓故障跳過安全開機；這需要實體接觸，不能遠端進行。
- 硬體設計缺陷：燒在晶片裡、無法以更新修補的問題，軟體無法修正。
- 以軟體調整電壓（Plundervolt、CLKSCREW）：需要 root 或核心權限。憲盾的硬體防線只能檢查與提高這條路的門檻（lockdown、封鎖 msr 模組、偵測開啟 `/dev/cpu/*/msr`），不能保證擋住已取得 root 的人。
- Rowhammer：不需 root 也可能觸發。伺服器的 ECC 記憶體能修正大部分單位元翻轉；憲盾只能在有 EDAC 計數器時，對修正錯誤暴增發出警報，沒有 EDAC 時回報「無法偵測」。
- 已經取得 root 的人可以停掉這些檢查、改掉 modprobe 設定或紀錄。硬體防線是提高門檻與留下紀錄，不是硬體信任根。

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


## Docker 一鍵試用

```
./try.sh
./try.sh --auto --zh
./try.sh --ci
./try.sh --clean
```

這會在本機建立映像，並在沒有網路的拋棄式容器內以監看模式重播 SSH 密碼噴灑與網頁探測，顯示燈號、偵測紀錄，並驗證 HMAC 紀錄鏈。容器需要 `NET_ADMIN`，因為常駐程式啟動時會建立自己的 nftables 表；`--network none` 讓這個表只存在容器內，不會改主機防火牆。

限制：這不是真實主機部署。容器沒有 systemd、journald、PAM 或主機 fanotify。封包擷取會忽略 loopback，而無網路容器只有 loopback，所以試用不重播連接埠掃描。監看模式只記錄，不會真的封鎖。
