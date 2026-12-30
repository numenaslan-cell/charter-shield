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

## 第十六條　硬體防線（草案，尚待發起人審定）
本工具可檢查核心 lockdown、msr 模組封鎖與 `/dev/cpu/*/msr`，回報 CPU 廠牌與微碼版本，並在有 EDAC 計數器時對 ECC 修正錯誤暴增發出警報。無法取得的資訊必須寫明「無法判定」或「無法偵測」，不得推測。載入 msr 模組、開啟 MSR 裝置或修改開機設定時，提出審批並依附則記錄；審批只表示管理者已知悉，不自動還原或變更系統。封鎖 msr 模組由管理者手動執行；開機設定只在管理者明確加上 --lockdown 時才加入 lockdown=integrity。選用的可疑程序監看預設關閉，只記錄警告，不自動處置。這些檢查不能防止實體接觸造成的硬體竄改或硬體設計缺陷，也不能保證擋住已取得 root 的人。

## English summary
Charter Shield defends only the host it runs on and never strikes back. Detections must state their reason and evidence; machine-like tempo is a heuristic, not proof of an AI attacker. Only logging, rate limiting, temporary single-IP bans, short login holds and temporary protection of targeted accounts (24 hours at most) may run automatically. Permanent bans, subnet blocks, killing processes, locking accounts and cutting a service account's egress require a human to type an exact, per-request confirmation string; a mismatch or timeout means no action. An admin allowlist is mandatory for enforcement, and protected admin accounts and critical processes are off limits. Monitor-only mode, one-step release and per-rule exceptions handle false positives. Every detection and action goes into an HMAC-chained log. The code and default thresholds are bound to this document by SHA-256; on mismatch the daemon falls back to monitoring and refuses approvals. Third-party rules keep their attribution and licenses. The six-bit appendix (APPENDIX-6BIT.md, derived from the Messiahs appendix, © 2026 陳嗣傑) is hash-bound here; its access masks persist until an admin waives them. Local cleanup and egress-allowlist changes need approval. Decoys are inert and local. Draft articles 12-15 cover time-limited suspension of password logins from unknown sources, in-memory HMAC password fingerprints, device-based exemptions on shared addresses, an opt-in retention policy, learned egress allowlists and labeled attribution. Draft article 16 covers hardware checks: lockdown, the msr module and devices, microcode reporting, EDAC corrected-error spikes, and approval requests for msr or boot-setting changes; unavailable information is reported as undetermined, and physical tampering and hardware design flaws are out of scope.

## 修訂紀錄
- 2026-12-30　建立草案。發起人指示：「做防禦端：在伺服器上偵測並擋下像 ARTEX 這種 AI 代理攻擊（高速掃描、噴灑密碼、異常連線），用憲法的閘門＋紀錄架構」
- 2026-12-30　產品定名憲盾 Charter Shield；第三條加入短暫暫停登入與暫時保護帳號，新增第九條。發起人指示：「很好 開始吧」（條文內容仍待審定）
- 2026-12-30　新增第十、十一條並綁定六位元附則；第三、四條相應修訂。發起人指示：「很好。開始」（條文內容仍待審定）
- 2026-12-30　新增第十二至十五條草案。發起人指示：「沒解決的解決 效果有限的也解決」（條文待審定）
- 2026-12-30　公開發布；程式路徑改名為 charter-shield，並依程式審查強化實作。條文未修改，仍待審定。發起人指示：「開公開 repo numenaslan-cell/charter-shield，設好 CI、CodeQL 和分支保護，發 v0.4.0」；「憲盾確認 沒問題了？ 代碼流程跟該加強及優化的？」
- 2026-12-30　新增第十六條草案（硬體防線）。發起人指示：「好。我們來做看看」（條文內容仍待審定）

- 2026-12-30　v0.6.0 新增受信任反向代理與 Cloudflare 支援（條文未修改，仍待審定）。發起人指示：「1.2.3.4 要」
- 2026-12-30　v0.7.0 補完已知弱點（Unix socket + SO_PEERCRED、IPv6 /64、防偽造 SYN 嫁禍、權限拆分與 systemd 加固、HMAC 跨檔輪替）並新增門檻隨機偏移、僅金鑰 SSH 強化與審批防淹沒（條文未修改，仍待審定）。其中 (f)、(g)、(h) 三項源於 2026-12-30 發起人陳嗣傑（Messiah D）主動發起之攻防討論——發起人提問：「依你的想法你覺的哪一個你覺得很容易突破的。你知道防禦的話也知道攻擊」（14:27），並核定加入：「你的想法呢？加？」（14:29）；原創概念與決策歸發起人所有，AI 僅協助實作。

## 附錄：執行代碼

| 路徑 | SHA-256 |
|---|---|
| `charter_shield/__init__.py` | `df1fc6fd4a247f6837774fd7ba424dbbe82b790c23043f150a323c56a9b9c80d` |
| `charter_shield/attrib.py` | `250047df51076ee5ec3b989dbf59ffc93a2d3269739748b66fa2357e350152b4` |
| `charter_shield/auditlog.py` | `133a6dc26f38e33b77a240e5a7b7bc05a84cf907829c3850cc9c66ef5876781d` |
| `charter_shield/cli.py` | `ecfada938fe49447cc85b55313656bd3cdcb25077521fbffb7a59e7e07f63e5d` |
| `charter_shield/collect.py` | `8b1cfbcf2b0883acee9cfc718ef7b308ebffe63ae72dc5f8d7f8f503642841de` |
| `charter_shield/config.py` | `e0441e26c7d957c056013eb9ec9d2929e22e34f8f8fc50c69261647c69e9c578` |
| `charter_shield/daemon.py` | `fa85ad9d925ef3726b3f01804223ea59bd0411106b94810fcb3cf75bc5fbf0b3` |
| `charter_shield/detect.py` | `e09723aa2dcaa09bdb3ee051817f59741c990a41936dad681a47852b98760f81` |
| `charter_shield/firewall.py` | `5f596558a6d1b01b67678fb684ac9b88a77590d2428aef0e601d2f604a60127e` |
| `charter_shield/gate.py` | `a336bd0d00e7cfe4640f9fd6453a32c7239fa7a9be180f52b232a7f6b1a71f5d` |
| `charter_shield/hardware.py` | `31c14caacb0ce5ff1097369f70c1b5ebd23637a48af03044b5f55c3c9b6669a3` |
| `charter_shield/hooks.py` | `73f72d55f919185183758d07c5fe2ca1dbc65e5b1453a3bcf6e47add7b53000e` |
| `charter_shield/integrity.py` | `fc652eb8c56599ed315aecfc86e4067375c0a0b56169a56d94d18a240f793803` |
| `charter_shield/jitter.py` | `ba4b7382fc53851476b6b71055d53614269ec8c951c4c836b53ae02098844ad6` |
| `charter_shield/lights.py` | `7cfa0167730a03d72520a2109367964f1b19d9227e29a519ba941b6f0ad32095` |
| `charter_shield/perfmon.py` | `2a19bdb1c33afc325f7c9166f7d9b98fd5758201828227a84cda73f8334301b8` |
| `charter_shield/policy.py` | `ff298ed7d632b16f0632397888c8f6dca1f8e6ae85823e5d7fe1490079c6a0df` |
| `charter_shield/priv_helper.py` | `8d99ca07f65d38cfb45a9987998c3538ad51f85dad8718983e37626fe0e62641` |
| `charter_shield/proxy.py` | `b64309e6694ed510ac07cc1c5bc2a8ddb6ac4c80404b14f6a85b28405eabb107` |
| `charter_shield/signatures.py` | `402f3f4d3f1005f08c46bd8c38edad53450601aa60fc25df37684cfe4282c057` |
| `charter_shield/util.py` | `b526de94fa3cd397f5e58cf6e60fc6bb9d4f4631af63184e1257c240e4ead2d4` |
| `deploy/charter-shield-egress.service` | `d332feb0a0268543949435eb1b7d69a912f1c4e6754660233fa28ad4de76365e` |
| `deploy/charter-shield-helper.service` | `fa26b8069b76dbffa20ff0ef64424f9ea9478346f29b9478b909cdb51c17683a` |
| `deploy/charter-shield-pam` | `77131636fd1add418f6114aa728aedb2d83483878819cadd7fc5d01a87625d49` |
| `deploy/charter-shield.service` | `a6bfe0eea426a8cee7f1c9b929a4b8169d6c14449b8fbf56b6c747e9b56047d1` |
| `deploy/hidden-link.html` | `595927c1d72b381dd58944ffcadbd99f195c0a09c497232a8f0f5b8351bf6522` |
| `deploy/nginx-proxy-realip.conf` | `2b0be50d6a0428d581bbfafdce8634c2ce33e15d1f95e3f482fa1234570b82ff` |
| `deploy/nginx-shield-failclosed.conf` | `f4a127a021de754857353ce897457f3d7068d153237ed904e04ac0d05fe2cb15` |
| `deploy/nginx-shield-failopen.conf` | `d2caf2336758632fa686f451dd7f5f030d7850b4f171e1a65085d2878e4fe02b` |
| `deploy/nginx-shield-proxy.conf` | `4b72b3adc2e3d6f100f9dca0aa6f613aad634998fab77c72c7cdae262d172470` |
| `deploy/nginx-shield-unix.conf` | `3d6f02eb598fc137d9d5aef49818bc37dade557d215c9377ba6669d6d6b08a06` |
| `deploy/pam-sshd.snippet` | `eab57831654f59438ee4c23480b5f6da20462e3a221e57c34ddaffee95924d96` |
| `deploy/shield-trap.conf` | `0d364a4649f8f100b13e16fb2da915948039f37ff6175eed0734ef2e608cdccd` |
| `deploy/sshd-keys-only.conf` | `82701d01a80596ee61ca2e860521582cec6b518755e31dc44ef18c8685c2d0f9` |
| `deploy/sshd-mfa.conf` | `063e289d44928bd523806e99ea496e302163c3661bc1ecd8aabb836f3753c994` |
| `APPENDIX-6BIT.md` | `ea8f2e88cb7da7b5a77619048b3277696a738b2989a7848f4fd08c02907094e1` |
| `config/default.json` | `49a1e906425db8ccef1d215fdb4b89102fb248eb6a600b56fe30f25e8af4bbcb` |
| `install.sh` | `7f5365cb76d3ac7a924c646eb55c650ddf61e046b0dcb03bd42bddd06db73f8e` |
