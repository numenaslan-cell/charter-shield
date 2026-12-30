# 程式與流程審查（v0.4.0 → v0.4.1，2026-12-30）

由協助實作的 AI 自行審查，不是獨立稽核。範圍：charter_shield/ 全部模組、deploy/、install.sh、examples/。回歸測試在 tests/test_v041.py。

## 流程
事件來源 → 單一主迴圈 → Detector → Gate（自動處置或待審）→ nftables／主機動作；每一步寫入 HMAC 紀錄，重啟時由紀錄重建。CLI 與掛勾的執行緒只把請求放進佇列。

## 已修正

| # | 類別 | 發現 | 修正 | 測試 |
|---|---|---|---|---|
| 1 | 權限 | 狀態目錄未檢查擁有者與權限 | 拒絕連結、非本人或他人可寫的目錄；執行目錄同樣檢查 | test_state_dir_must_be_private |
| 2 | 權限 | 指紋與回呼金鑰、狀態暫存檔會跟隨符號連結，並靜默改權限 | O_NOFOLLOW、read_private、fsync；doctor 檢查所有金鑰 | test_key_and_save_refuse_symlink |
| 3 | 權限 | 可與舊版並存；升級時 PAM 程式短暫不可執行；從安裝目錄執行會刪光自己 | 拒絕並存與原地安裝，一次以 755 安裝，目錄指定 root | test_installer_guards |
| 4 | 注入 | Python 接受含任意字元的 IPv6 介面範圍，可能進入 nft 腳本 | 一律拒絕 %；nft 參數再驗證 | test_nft_rejects_scope_and_kind |
| 5 | 注入 | usermod 到期日未驗證 | 只接受數字 | test_unlock_validates_expiry |
| 6 | 設定 | 接受 inf、非 ASCII 數字、比對不到的映射位址、根目錄、過小的視窗 | 驗證時拒絕 | test_config_validation |
| 7 | 偽造 | SSH 憑證 ID 可夾帶假位址 | 取金鑰指紋前的位址 | test_ssh_cert_id_spoof |
| 8 | 偽造 | syslog 前綴過寬 | 限定時間格式 | test_syslog_prefix |
| 9 | 偽造 | 引號內的 msec 被採信；離譜時間戳可擾亂視窗 | 忽略引號內的值；超出範圍改用現在時間 | test_web_msec_spoof、test_web_future_ts_clamped |
| 10 | 當機 | 掛勾 JSON 的孤立代理字元或過深巢狀會讓 daemon 當掉 | 清理字串、攔截 RecursionError、紀錄編碼容錯 | test_hook_malformed、test_log_surrogate_and_crash |
| 11 | 當機 | 紀錄檔換成 FIFO 會卡住；輪替時丟掉未讀內容 | 只開一般檔案，不跟隨他人的連結，輪替前讀完 | test_tail_fifo_and_rotation |
| 12 | 繞過 | `//admin`、`/x/../admin` 與雙重編碼可繞過前綴判斷 | 先化簡路徑 | test_path_normalisation |
| 13 | 偽造 | 本機使用者把程序改名 sshd 可偽造 recorded 歸屬 | 核對執行檔路徑 | test_fake_sshd_lineage |
| 14 | TOCTOU | 隔離先查 realpath 再搬移，中途可換成連結；硬連結會讓 chmod 改到別的檔案 | 逐層 O_NOFOLLOW 開目錄，用 fd 複製內容後移除原檔，上限 64MB | test_quarantine_hardlink_and_dir_symlink |
| 15 | TOCTOU | 結束 SSH 連線用 os.kill，PID 可能重用；取最小 PID 在 PID 繞回時選錯 | 改用 pidfd 並核對啟動時間，依父子關係選根，位址正規化 | test_kill_sessions_uses_pidfd_and_normalises |
| 16 | 當機 | 程序名稱含非 UTF-8 位元組會丟例外 | 容錯解碼 | test_proc_comm_bad_bytes |
| 17 | 審批 | 未處理同形字與部分隱形字元；status 直接印出帳號名 | 沿用 Messiahs 的 confirm_text、同形字白名單與警示；status 與 JSON 輸出轉義 | test_confusables |
| 18 | 審批 | 證據在 500 字截斷，清理清單可能看不到全部 | 審批畫面完整顯示 | test_pending_evidence_not_truncated |
| 19 | PAM | fail-closed 時白名單與監看模式也被擋；非物件回應讓程式崩潰 | 白名單、本機、監看模式放行；檢查回應型別與對端身分；整體 5 秒期限 | test_pam_fallback_edges、test_pam_bad_reply |
| 20 | PAM | 對方逾時放棄後仍處理 check，占住名額 | 過期的 check 不處理 | test_expired_check_not_consumed |
| 21 | 掛勾 | 白名單來源碰到誘餌帳號也被拒 | 白名單放行 | test_honey_does_not_block_allowlist |
| 22 | 範例 | 超長帳號讓請求失效而 fail-open；非 ASCII 簽章丟例外 | 截斷輸入並驗證型別 | test_client_truncates |
| 23 | 資源 | 依來源分的表與佇列無上限 | 每表 20000 筆、淘汰最舊；佇列與全域事件設上限 | test_detector_caps |
| 24 | 資源 | 偽造 SYN 洪水可無限寫入紀錄 | 掃描類偵測每分鐘上限 120 筆，之後彙總一筆 | test_flood_suppressed |
| 25 | 資源 | socket 與 HTTP 執行緒無上限；佇列滿時卡住 | 連線上限、讀取總期限、佇列滿即丟棄 | test_queue_and_conn_limits |
| 26 | 資源 | 表滿時整張清空 | 只淘汰最舊的一成 | test_known_evicts_partially |
| 27 | 資源 | 攻擊者可塞滿待審佇列 | 保留 2 格給手動請求 | test_pending_reserve |
| 28 | storm | 手動解除後立刻又被觸發；單一 IPv6 主機可湊滿來源數 | 解除後一個週期內不再進入；IPv6 以 /64 計 | test_storm_release_grace、test_storm_ipv6_prefix |
| 29 | IPv6 | unban 不接受其他寫法；映射網段可繞過重疊檢查 | 正規化並拒絕映射網段 | test_release_normalises |
| 30 | 防火牆 | 重疊的永久封鎖讓 nft 失敗 | 提出時拒絕，重放時不中止 | test_overlapping_perm |
| 31 | 時鐘 | 時鐘倒退會延長封鎖與審批期限、凍結冷卻與排程 | 排程改單調時鐘；還原時夾住上限；冷卻取絕對差 | test_clock_backwards |
| 32 | 行為 | hook_only 下非同步暫停仍動防火牆 | 改在掛勾層 | test_hook_only_hold |
| 33 | 復原 | 執行途中當機無痕；memory.json 格式錯會起不來；單一壞事件中止主迴圈 | 記錄 interrupted；捨棄壞狀態；略過壞事件 | test_interrupted_and_corrupt_memory、test_bad_event_skipped |
| 34 | HMAC | 第一筆寫入後、錨點前當機會無法啟動；錨點未 fsync | 先寫空錨點並 fsync | test_log_surrogate_and_crash |
| 35 | 效能 | 每寫一筆就重讀並雜湊整份紀錄兩次 | 平時檢查長度、尾端與錨點，每 60 秒完整驗證 | test_log_write_is_incremental、test_log_tamper_detected |
| 36 | 效能 | 重複解析時間、statistics 較慢、冷卻中仍重算 | 快取、改寫計算、略過冷卻中的計算 | test_perf_helpers |
| 37 | 自我檢查 | doctor 實測連外時若規則表剛好重建、計數歸零，會誤報失敗（推測原因） | 一併檢查送出是否被核心拒絕 | test_probe_survives_counter_reset |
| 38 | CodeQL | 範例的密碼指紋用快速雜湊；測試接收端綁 0.0.0.0 | Python 範例改用 PBKDF2-HMAC-SHA256；接收端只綁測試位址 | test_client_truncates |

確認原本就沒問題的部分：外部指令都用參數陣列，不經 shell；ctl socket 0600 並核對對端 uid；kill_process 已用 pidfd；sshd 解析已從行尾比對；確認字串逐字比對；高風險動作不能由設定改成自動。

## 效能
單次本機量測：20000 行網頁紀錄解析加偵測 0.54 → 0.30 秒；連續寫 1500 筆 HMAC 紀錄（停用 fsync）1.25 → 0.19 秒。實際寫入仍受 fsync 限制。

## 取捨與未修正
- **storm 鎖人**：攻擊者持續攻擊仍可讓 storm 一再啟動，從新地點用密碼登入的管理者會被擋。沒有豁免管理帳號，否則攻擊者只要改打管理帳號。請使用金鑰登入、白名單或主控台。帳號預算同理。
- **HMAC**：舊紀錄在執行中被原地竄改，最多延遲 60 秒才發現。寫到一半的最後一行仍會停止服務，需人工處理。紀錄不輪替，全部載入記憶體。拿到 root 的人可重寫整條鏈。
- **當機空窗**：已批准但中斷的動作只會提示，不自動補做或回復。
- **IPv6**：偵測、封鎖與 nft 限速仍以單一位址計，持有 /64 的攻擊者可輪換。帶延伸標頭的 IPv6 SYN 不會被擷取。
- **SYN 可偽造**，可讓別人被暫時封鎖。
- **淘汰策略**：大量來源可把舊計數擠出記憶體。
- **本機信任**：任何本機使用者都能呼叫 127.0.0.1:8899 偽造來源；能寫 hook socket 或掛勾檔的帳號也能。file 模式的 syslog 可被本機使用者偽造，建議用 journald。
- **PAM**：設定檔讀不到或 PAM_RHOST 不是 IP（UseDNS yes）時放行。
- **隔離**：最後核對與 unlink 之間仍有極短空窗，只影響同一目錄；不保留中繼資料。
- **回呼**沒有防重放機制，應用程式應冪等處理。範例沿用用戶端帶來的裝置 cookie。
- daemon 以 root 執行，沒有拆分權限。
- 時鐘往前跳會讓處置提早到期。
- 不支援 CDN 或反向代理後方。

## v0.7.0 補完項目（2026-12-30）

| 項目 | 原弱點 | v0.7.0 修正 | 測試 |
|---|---|---|---|
| (a) 本機掛勾身分 | 本機任何帳號皆可呼叫 `127.0.0.1:8899` 偽造來源 | 新增 Unix socket `/run/charter-shield/auth.sock` + `SO_PEERCRED` 驗證與 `deploy/nginx-shield-unix.conf`；舊 TCP 保留供移轉並由 doctor 警告 | test_v07、e2e_v07 |
| (b) IPv6 輪換 | 偵測與封鎖以單一 IPv6 計，持有 `/64` 可輪換 | 預設改以 `/64`（可設定）彙總、封鎖與限速，nft `ban6`/`slow6` 改用 `flags interval,timeout;` | test_v07、e2e_v07 |
| (c) 偽造 SYN 嫁禍 | 偽造來源 IP 的 SYN 掃描可害無辜者被暫時封鎖 | 未完成 TCP 握手／未進應用紀錄的純 SYN 來源只套用 `rate_limit`，不觸發 `temp_ban` | test_v07、e2e_v07、e2e |
| (d) 權限拆分 | daemon 全程以 root 執行 | 新增最小特權輔助程序 `priv_helper.py`（`priv.sock` + `SO_PEERCRED` 白名單動作）與 `charter-shield.service` systemd 加固 | test_v07、e2e_v07 |
| (e) 紀錄輪替 | 紀錄不輪替，全部載入記憶體 | 支援跨檔原子輪替（`log.NNNNNN.jsonl`）與跨檔 HMAC 串鏈驗證（`verify-log`、`rotate-log`） | test_v07、e2e_v07 |
| (f) 門檻隨機偏移 | 公開預設門檻可被攻擊者貼著下方試探 | 每台安裝私密種子衍生 `±20%` 決定性偏移，只記錄與顯示雜湊指紋；測試可停用或固定種子 | test_v07、e2e_v07 |
| (g) 僅金鑰 SSH | 密碼登入開啟時受分散式攻擊模式鎖定影響 | `doctor` 標記密碼登入；新增 `charter-shield harden --ssh-keys-only`（先查公鑰防鎖人、經審批、失敗回滾）；關閉密碼登入後 storm 密碼鎖定即不適用 | test_v07、e2e_v07 |
| (h) 審批防淹沒 | 大量高風險事件可能淹沒審批者 | 同類待審自動合併計數與目標、每分鐘限流、保留 2 格管理者名額、`status` 顯示待審摘要 | test_v07、e2e_v07 |

**概念來源註記（f、g、h）**：以上三項源於 2026-12-30 發起人陳嗣傑（Messiah D）主動發起之攻防討論——發起人提問：「依你的想法你覺的哪一個你覺得很容易突破的。你知道防禦的話也知道攻擊」（14:27），並核定加入：「你的想法呢？加？」（14:29）。原創概念與決策歸發起人所有，AI 僅協助實作。

### systemd 可寫路徑
`ProtectSystem=strict` 下，帳號鎖定原本呼叫 `usermod`。`usermod` 會在 `/etc` 建立以 PID 命名的鎖檔與 `shadow+` 暫存檔再 rename，因此只把 `/etc/shadow` 列進 `ReadWritePaths` 時鎖定會失敗。解法不是把整棵 `/etc` 開放給 root daemon，而是改為對既有 `/etc/shadow` 原地改寫到期欄位（同一 inode，不在 `/etc` 建立新檔）。daemon 的 `ReadWritePaths` 只包含狀態與執行目錄、`/etc/shadow`、sshd drop-in 目錄、modprobe.d、既有的 systemd 與 D-Bus drop-in 目錄，以及網站目錄。限制：原地改寫若在寫入中途當機，`/etc/shadow` 可能不完整；`usermod` 的 rename 較能避免這種情況。
