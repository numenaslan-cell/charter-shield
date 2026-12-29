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
每一次偵測、處置、拒絕、審批與解除，都寫入 HMAC 串鏈紀錄。紀錄只保留判斷所需的內容，不記錄登入密碼，命令列中看似密碼或權杖的部分先遮蔽。紀錄遭改動時停止運作。

## 第八條　規約與程式綁定
執行程式與預設門檻的 SHA-256 列在附錄。安裝時另記下本文件的雜湊。任何一項不符，本工具退回監看模式並拒絕審批，doctor 判定失敗。

## 第九條　外部規則
採用外部偵測規則時，必須確認授權允許、保留出處與授權聲明；要求署名的規則，命中紀錄也要列出作者。

## 第十條　附則
來源的六位元燈號、必需位、累犯、加倍與就地清理，依 APPENDIX-6BIT.md 辦理。該附則改寫自 Messiahs 附則（© 2026 陳嗣傑），其 SHA-256 列入附錄，受第八條約束。

## 第十一條　誘餌
誘餌只放在本機，內容為純文字或不存在的帳號，不得包含會在對方機器上執行的內容，也不得用於反擊。

## English summary
Charter Shield defends only the host it runs on and never strikes back. Detections must state their reason and evidence; machine-like tempo is a heuristic, not proof of an AI attacker. Only logging, rate limiting, temporary single-IP bans, short login holds and temporary protection of targeted accounts (24 hours at most) may run automatically. Permanent bans, subnet blocks, killing processes, locking accounts and cutting a service account's egress require a human to type an exact, per-request confirmation string; a mismatch or timeout means no action. An admin allowlist is mandatory for enforcement, and protected admin accounts and critical processes are off limits. Monitor-only mode, one-step release and per-rule exceptions handle false positives. Every detection and action goes into an HMAC-chained log. The code and default thresholds are bound to this document by SHA-256; on mismatch the daemon falls back to monitoring and refuses approvals. Third-party rules keep their attribution and licenses. The six-bit appendix (APPENDIX-6BIT.md, derived from the Messiahs appendix, © 2026 陳嗣傑) is hash-bound here; its access masks persist until an admin waives them. Local cleanup and egress-allowlist changes need approval. Decoys are inert and local.

## 修訂紀錄
- 2026-12-30　建立草案。發起人指示：「做防禦端：在伺服器上偵測並擋下像 ARTEX 這種 AI 代理攻擊（高速掃描、噴灑密碼、異常連線），用憲法的閘門＋紀錄架構」
- 2026-12-30　產品定名憲盾 Charter Shield；第三條加入短暫暫停登入與暫時保護帳號，新增第九條。發起人指示：「很好 開始吧」（條文內容仍待審定）
- 2026-12-30　新增第十、十一條並綁定六位元附則；第三、四條相應修訂。發起人指示：「很好。開始」（條文內容仍待審定）

## 附錄：執行代碼

| 路徑 | SHA-256 |
|---|---|
| `shield/__init__.py` | `1b2ec86c2c3f57bd123f8b7c13046d3ec07b95cdf0c77552479a9141852b29d4` |
| `shield/auditlog.py` | `6814cb0a3bb62aa0290c6ba0a98e08890d1778383c271ff9dc8a8f025205e07f` |
| `shield/cli.py` | `db0baaf8526c1aa6173e8cd0895c55722e5e6f8c74dceefe17f8bf3a1893f7ce` |
| `shield/collect.py` | `5ff67660707535ab9f019fc01a05a9ec4cf99a29bfd8a1e404066f2dcbf278f2` |
| `shield/config.py` | `52aa6133082fc5e81ffab1edf2e7b20cc11a109458ff70c6a1d660dd12dae063` |
| `shield/daemon.py` | `e1ad4890832b93517719069dbae2ee4a15fa6f7d62321309420d75e5858e2ee6` |
| `shield/detect.py` | `599683ac4c1458d6c3a9fc6877fbc62d00f596b6d23ca02523210641ad610053` |
| `shield/firewall.py` | `2671c567e066e9441b231a25245f23c7f0866f6c9220d1ef96f879fc4d5f40f8` |
| `shield/gate.py` | `309cc9fda47eaaf1099d5e3e31736a1259a1ed1c5c8fd6b6ca4ba92adc5e903c` |
| `shield/hooks.py` | `9f600446298f3a6674cfac2b082a9a69a902f08797480d3542c6c0457b83557b` |
| `shield/integrity.py` | `bd5f1420066b924ae91b380bda1a8edb04bcf463ca0df157b6690e6f04787050` |
| `shield/lights.py` | `9f7af1dec3006f736f7bf153d08dc104c75a64c89165d04fb3da164e77bd7960` |
| `shield/signatures.py` | `402f3f4d3f1005f08c46bd8c38edad53450601aa60fc25df37684cfe4282c057` |
| `shield/util.py` | `ce46863ebe15913b1f0b1dd70a6242a0595ff9747f252fd2e7f594ebadb2a909` |
| `deploy/agent-shield-egress.service` | `f29eb68e44f6844b42e9ad278ecd82e9ac4eaf5411d833eae141857198d0af21` |
| `deploy/agent-shield-pam` | `1510c212ede18b4ccb04a58d8d646a88c10ac26d9bf638f99ac5201403b40771` |
| `deploy/agent-shield.service` | `f7998426462ce11ec6db20c8da749f4337cf7304f857f298e3497ac791921976` |
| `deploy/hidden-link.html` | `595927c1d72b381dd58944ffcadbd99f195c0a09c497232a8f0f5b8351bf6522` |
| `deploy/nginx-shield-failclosed.conf` | `f4a127a021de754857353ce897457f3d7068d153237ed904e04ac0d05fe2cb15` |
| `deploy/nginx-shield-failopen.conf` | `d2caf2336758632fa686f451dd7f5f030d7850b4f171e1a65085d2878e4fe02b` |
| `deploy/pam-sshd.snippet` | `67e58502495e557774065408076f17d554581883571bd5142ab2d7f7dc56cc4d` |
| `deploy/shield-trap.conf` | `0d364a4649f8f100b13e16fb2da915948039f37ff6175eed0734ef2e608cdccd` |
| `APPENDIX-6BIT.md` | `65e1c7fa16dc71029a9660c59c315988cf0a59c0068f8fed868220d96bf0e34b` |
| `config/default.json` | `408f89754aa46e9244607c48b397aa46ba47674f9925e4c4e592723f6c16611c` |
| `install.sh` | `260eac8d0b963f2f0f3409e37d750763a94c47c572deed5d1111ec02dae5dc84` |
