# 守門規約（憲盾 Charter Shield 防禦規則）

發起與構想：陳嗣傑 Messiah D（GitHub @numenaslan-cell）。本文件為原型草案，由 AI 協助起草，尚待發起人審定。

## 第一條　目的與範圍
本工具只保護安裝它的這台伺服器。它觀察登入、連線、網頁存取與主機上的異常，並在本機阻擋。不得對外部主機反擊、掃描或探測。

## 第二條　誠實
偵測結果是依規則與門檻做出的判斷，必須寫出理由與證據。請求節奏過快或過規律只是啟發式線索，不得宣稱已證實背後是 AI。沒有執行的處置不得記為已執行。

## 第三條　可自動執行的處置
只有五種：記錄、限速、暫時封鎖單一 IP、短暫暫停登入、暫時保護受攻擊的帳號。除記錄外都必須附期限，最長 24 小時，到期自動解除。暫時保護帳號只限制陌生來源的嘗試次數，不等同鎖定帳號。每分鐘自動封鎖的數量有上限，超過就只記錄。

## 第四條　必須人工批准的處置
永久封鎖、封鎖整個網段、終止程序、鎖定帳號、切斷服務帳號的對外連線。批准時必須逐字輸入該筆請求專屬的確認字串；不符視同拒絕，逾時不執行。批准後、執行前要再檢查一次目標。設定檔不得把這些動作改成自動。

## 第五條　不把管理者鎖在外面
啟用實際阻擋前必須設定管理者白名單。任何處置都不得封鎖白名單內的位址、本機位址，或涵蓋它們的網段；不得鎖定或切斷 root 與管理帳號；不得終止系統關鍵程序。

## 第六條　誤判
新環境建議先用監看模式，只記錄、不動手。管理者可以隨時直接解除封鎖、斷網與鎖帳號。正常的部署、監控與服務對外連線，應列入各規則的例外清單。

## 第七條　紀錄
每一次偵測、處置、拒絕、審批與解除，都寫入 HMAC 串鏈紀錄。紀錄只保留判斷所需的內容，不記錄登入密碼，命令列中看似密碼或權杖的部分先遮蔽。紀錄遭改動時停止運作。

## 第八條　規約與程式綁定
執行程式與預設門檻的 SHA-256 列在附錄。安裝時另記下本文件的雜湊。任何一項不符，本工具退回監看模式並拒絕審批，doctor 判定失敗。

## 第九條　外部規則
採用外部偵測規則時，必須確認授權允許、保留出處與授權聲明；要求署名的規則，命中紀錄也要列出作者。

## English summary
Charter Shield defends only the host it runs on and never strikes back. Detections must state their reason and evidence; machine-like tempo is a heuristic, not proof of an AI attacker. Only logging, rate limiting, temporary single-IP bans, short login holds and temporary protection of targeted accounts (24 hours at most) may run automatically. Permanent bans, subnet blocks, killing processes, locking accounts and cutting a service account's egress require a human to type an exact, per-request confirmation string; a mismatch or timeout means no action. An admin allowlist is mandatory for enforcement, and protected admin accounts and critical processes are off limits. Monitor-only mode, one-step release and per-rule exceptions handle false positives. Every detection and action goes into an HMAC-chained log. The code and default thresholds are bound to this document by SHA-256; on mismatch the daemon falls back to monitoring and refuses approvals. Third-party rules keep their attribution and licenses.

## 修訂紀錄
- 2026-12-30　建立草案。發起人指示：「做防禦端：在伺服器上偵測並擋下像 ARTEX 這種 AI 代理攻擊（高速掃描、噴灑密碼、異常連線），用憲法的閘門＋紀錄架構」
- 2026-12-30　產品定名憲盾 Charter Shield；第三條加入短暫暫停登入與暫時保護帳號，新增第九條。發起人指示：「很好 開始吧」（條文內容仍待審定）

## 附錄：執行代碼

| 路徑 | SHA-256 |
|---|---|
| `shield/__init__.py` | `4dcef42f51e8cd5cad5100e42283df2cd0d92043bfcfd0a8f13d3e30475465e9` |
| `shield/auditlog.py` | `6814cb0a3bb62aa0290c6ba0a98e08890d1778383c271ff9dc8a8f025205e07f` |
| `shield/cli.py` | `8519b292e6d3f6202d432ac96823b813a3f98f96cb50c0b0896a2aab54b175ae` |
| `shield/collect.py` | `5ff67660707535ab9f019fc01a05a9ec4cf99a29bfd8a1e404066f2dcbf278f2` |
| `shield/config.py` | `a92bafb984cad09da3ae1fed653d82f095b26b9cd17b18a130511a80e35ed1c4` |
| `shield/daemon.py` | `74275e664bf854b66778be2cb7de56a7a9f65709ab30ae1035282121c3309ae7` |
| `shield/detect.py` | `7c02519529b1838068f8e2ffe9685fe6c9d49fe33c6749b9080d973c3471c4e0` |
| `shield/firewall.py` | `bc42bef31963c6aa30c2dab9f69a397a38441b21af10820c1977229bdc50dfba` |
| `shield/gate.py` | `9b92cecfcf28ffb0c2c83da925fdc5290c42a317c39b44421dfb139588425150` |
| `shield/integrity.py` | `36a7ec78603e1c1e544c3388dd3c0eeea9a09becb5271c15ed3968be5cb350c8` |
| `shield/signatures.py` | `402f3f4d3f1005f08c46bd8c38edad53450601aa60fc25df37684cfe4282c057` |
| `shield/util.py` | `ce46863ebe15913b1f0b1dd70a6242a0595ff9747f252fd2e7f594ebadb2a909` |
| `config/default.json` | `57aa398a2dd8c8407f25e08ca29271c7f96b000900574423d15c31d613183d51` |
| `deploy/agent-shield.service` | `8c90b86043b0ab73a44739eebcc1ba8d4d0dc4a11e266f7d214b01a9c0cc0fdc` |
| `install.sh` | `212c8691f09ea1b87aca9a58ee6cc02498168900ec96fdbac15fe35bb89b389b` |
