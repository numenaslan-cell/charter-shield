# 守門規約（憲盾 Charter Shield 防禦規則）

發起與構想：陳嗣傑 Messiah D（GitHub @numenaslan-cell）。本文件為原型草案，由 AI 協助起草，尚待發起人審定。

## 第一條　目的與範圍
本工具只保護安裝它的這台伺服器。它觀察登入、連線、網頁存取與主機上的異常，並在本機阻擋。不得對外部主機反擊、掃描或探測。

## 第二條　誠實
偵測結果是依規則與門檻做出的判斷，必須寫出理由與證據。請求節奏過快或過規律只是啟發式線索，不得宣稱已證實背後是 AI。沒有執行的處置不得記為已執行。

## 第三條　可自動執行的處置
記錄、限速、暫時封鎖單一 IP、短暫暫停登入、暫時保護受攻擊的帳號。除記錄外都必須附期限，最長 24 小時，到期自動解除。另依附則記錄違規並在掛勾處執行必需位遮罩與累犯關閉；這項限制沒有期限，只能由管理者豁免解除。暫時保護帳號只限制陌生來源的嘗試次數，不等同鎖定帳號。每分鐘自動封鎖的數量有上限，超過就只記錄。

## 第四條　必須人工批准的處置
永久封鎖、封鎖整個網段、終止程序、鎖定帳號、切斷服務帳號的對外連線、就地清理，以及啟用、停用或修改連外允許清單。批准時必須逐字輸入該筆請求專屬的確認字串；不符視同拒絕，逾時不執行。批准後、執行前要再檢查一次目標。設定檔不得把這些動作改成自動。

## 第五條　不把管理者鎖在外面
啟用實際阻擋前必須設定管理者白名單。任何處置都不得封鎖白名單內的位址、本機位址，或涵蓋它們的網段；不得鎖定或切斷 root 與管理帳號；不得終止系統關鍵程序。

## 第六條　誤判
新環境建議先用監看模式，只記錄、不動手。管理者可以隨時直接解除封鎖、斷網與鎖帳號。正常的部署、監控與服務對外連線，應列入各規則的例外清單。

## 第七條　紀錄
每一次偵測、處置、拒絕、審批與解除，都寫入 HMAC 串鏈紀錄。紀錄只保留判斷所需的內容，不記錄登入密碼（指紋的處理見第十三條），命令列中看似密碼或權杖的部分先遮蔽。紀錄遭改動時停止運作。

## 第八條　規約與程式綁定
執行程式與預設門檻的 SHA-256 列在附錄。安裝時另記下本文件的雜湊。任何一項不符，本工具退回監看模式並拒絕審批，doctor 判定失敗。

## 第九條　外部規則
採用外部偵測規則時，必須確認授權允許、保留出處與授權聲明；要求署名的規則，命中紀錄也要列出作者。

## 第十條　附則
來源的六位元燈號、必需位、累犯、加倍與就地清理，依 APPENDIX-6BIT.md 辦理。該附則改寫自 Messiahs 附則（© 2026 陳嗣傑），其 SHA-256 列入附錄，受第八條約束。

## 第十一條　誘餌
誘餌只放在本機，內容為純文字或不存在的帳號，不得包含會在對方機器上執行的內容，也不得用於反擊。

## 第十二條　登入前把關（草案）
大量陌生來源同時登入失敗時，可暫時停止陌生來源的密碼登入；每個帳號與每個陌生 SSH 來源有失敗次數上限。這些限制都有期限，最長 24 小時。已知來源、已驗證裝置與金鑰登入不受影響。

## 第十三條　密碼指紋（草案）
為辨識重複送出同一個錯誤密碼的用戶端，可在記憶體中把嘗試的密碼轉成 HMAC 指紋。明文不得保存、傳送或記錄；指紋只存在記憶體並限期捨棄，不寫入紀錄。金鑰只有 root 可讀。

## 第十四條　共用位址與保存期限（草案）
已驗證且自身無違規的裝置，不承擔同一位址上其他人的紀錄；該裝置自己的違規記在裝置上。燈號不自動恢復。管理者可選擇啟用保存期限，捨棄長期閒置來源的紀錄；此選項預設關閉。

## 第十五條　連外學習與歸屬（草案）
可依觀察到的連線提出允許清單，仍須人工批准才啟用。清單可含網域。清理清單的每一項須標明是實際記錄還是推測。撤銷通知只送到本機。

## English summary
Charter Shield defends only the host it runs on and never strikes back. Detections must state their reason and evidence; machine-like tempo is a heuristic, not proof of an AI attacker. Only logging, rate limiting, temporary single-IP bans, short login holds and temporary protection of targeted accounts (24 hours at most) may run automatically. Permanent bans, subnet blocks, killing processes, locking accounts and cutting a service account's egress require a human to type an exact, per-request confirmation string; a mismatch or timeout means no action. An admin allowlist is mandatory for enforcement, and protected admin accounts and critical processes are off limits. Monitor-only mode, one-step release and per-rule exceptions handle false positives. Every detection and action goes into an HMAC-chained log. The code and default thresholds are bound to this document by SHA-256; on mismatch the daemon falls back to monitoring and refuses approvals. Third-party rules keep their attribution and licenses. The six-bit appendix (APPENDIX-6BIT.md, derived from the Messiahs appendix, © 2026 陳嗣傑) is hash-bound here; its access masks persist until an admin waives them. Local cleanup and egress-allowlist changes need approval. Decoys are inert and local. Draft articles 12-15 cover time-limited suspension of password logins from unknown sources, in-memory HMAC password fingerprints, device-based exemptions on shared addresses, an opt-in retention policy, learned egress allowlists and labeled attribution.

## 修訂紀錄
- 2026-12-30　建立草案。發起人指示：「做防禦端：在伺服器上偵測並擋下像 ARTEX 這種 AI 代理攻擊（高速掃描、噴灑密碼、異常連線），用憲法的閘門＋紀錄架構」
- 2026-12-30　產品定名憲盾 Charter Shield；第三條加入短暫暫停登入與暫時保護帳號，新增第九條。發起人指示：「很好 開始吧」（條文內容仍待審定）
- 2026-12-30　新增第十、十一條並綁定六位元附則；第三、四條相應修訂。發起人指示：「很好。開始」（條文內容仍待審定）
- 2026-12-30　新增第十二至十五條草案。發起人指示：「沒解決的解決 效果有限的也解決」（條文待審定）

## 附錄：執行代碼

| 路徑 | SHA-256 |
|---|---|
| `shield/__init__.py` | `c3d314c44064c75d41b7f2c9f5b961e863bcf2c62b3f10d70a429bea62c75685` |
| `shield/attrib.py` | `15ee117d2d99446c602d9632d8fe54834e5cb305c4e3a3a429815e46d6f44dc9` |
| `shield/auditlog.py` | `6814cb0a3bb62aa0290c6ba0a98e08890d1778383c271ff9dc8a8f025205e07f` |
| `shield/cli.py` | `3c4e2b038bfcc684a567a62f09103f91ca4e7610a3b8ad8db25cf38223fa133d` |
| `shield/collect.py` | `73616defc0015c870f3fd425dc1a4c53cf69beb441531ee488204fd5617b5f12` |
| `shield/config.py` | `80c8795d3a9af17c42edd9133837182cb78ca97c5a3aaf669e80baa673ca5cef` |
| `shield/daemon.py` | `7fed9ec2660e831e4ab1d1eac0bf7354b1f753626292937b68fe3853362b9824` |
| `shield/detect.py` | `599683ac4c1458d6c3a9fc6877fbc62d00f596b6d23ca02523210641ad610053` |
| `shield/firewall.py` | `380036ad8d1fb25b3ce9bf23758359c9c0b84ea79d0d63cb0fb0399abe2e233b` |
| `shield/gate.py` | `54ff002ee802eb2b222df813a9d9ea48a89cdbc54dbd95abc7218aad45df4c3b` |
| `shield/hooks.py` | `c682e3b0fa4b1d75b19f41d87b74aece767e066d333660ce8dc483f97dbee6c3` |
| `shield/integrity.py` | `bd5f1420066b924ae91b380bda1a8edb04bcf463ca0df157b6690e6f04787050` |
| `shield/lights.py` | `cbf31ebcf5d1b526746cf07df969e4256838208ab730475054ae39bd0b5d5017` |
| `shield/policy.py` | `da4e2da6985575968aab724a02cbfb93e6280ca697ef96e43042a248f9c3f170` |
| `shield/signatures.py` | `402f3f4d3f1005f08c46bd8c38edad53450601aa60fc25df37684cfe4282c057` |
| `shield/util.py` | `ce46863ebe15913b1f0b1dd70a6242a0595ff9747f252fd2e7f594ebadb2a909` |
| `deploy/agent-shield-egress.service` | `f29eb68e44f6844b42e9ad278ecd82e9ac4eaf5411d833eae141857198d0af21` |
| `deploy/agent-shield-pam` | `c1efb247ecfb494e06c28d881e733e2ed3a31889103916496cb6d9fa6be96ad4` |
| `deploy/agent-shield.service` | `f7998426462ce11ec6db20c8da749f4337cf7304f857f298e3497ac791921976` |
| `deploy/hidden-link.html` | `595927c1d72b381dd58944ffcadbd99f195c0a09c497232a8f0f5b8351bf6522` |
| `deploy/nginx-shield-failclosed.conf` | `f4a127a021de754857353ce897457f3d7068d153237ed904e04ac0d05fe2cb15` |
| `deploy/nginx-shield-failopen.conf` | `d2caf2336758632fa686f451dd7f5f030d7850b4f171e1a65085d2878e4fe02b` |
| `deploy/pam-sshd.snippet` | `bebfb9422e3eb0473bf37bb2ca6e42fd11ae6123e62fa0eaba4e5604555cca16` |
| `deploy/shield-trap.conf` | `0d364a4649f8f100b13e16fb2da915948039f37ff6175eed0734ef2e608cdccd` |
| `deploy/sshd-keys-only.conf` | `82701d01a80596ee61ca2e860521582cec6b518755e31dc44ef18c8685c2d0f9` |
| `deploy/sshd-mfa.conf` | `063e289d44928bd523806e99ea496e302163c3661bc1ecd8aabb836f3753c994` |
| `APPENDIX-6BIT.md` | `ea8f2e88cb7da7b5a77619048b3277696a738b2989a7848f4fd08c02907094e1` |
| `config/default.json` | `c969f1b6faa8cbf62d9b6ab5c974a64e57429f93d8eede624a4b58f658c35e7e` |
| `install.sh` | `260eac8d0b963f2f0f3409e37d750763a94c47c572deed5d1111ec02dae5dc84` |
