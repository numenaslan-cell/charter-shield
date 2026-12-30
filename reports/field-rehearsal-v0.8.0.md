# 憲盾現場測試報告

實驗 VM 預演，不是真實流量現場測試。

- DOCTOR SUMMARY pass=26 warn=7 fail=0
- OK 44 筆紀錄驗證通過 head=44:6ee05f9f700c98b907ed4e3bee0dcf6ec592cf485b3f23d46a958c45e9279cfb
- Charter Shield 0.7.1｜模式 monitor｜已執行 1 秒｜紀錄 44 筆

## 原始收集

```
collected_at=2026-12-30T10:15:00+00:00
hostname=messiahs-demo
Charter Shield 0.7.1｜模式 monitor｜已執行 1 秒｜紀錄 44 筆
來源：sshd:journald, syn-capture, attrib:fanotify, proc:netlink, files, outbound:nft, hardware:fanotify, hook:socket, http_unix:/run/charter-shield/auth.sock, http:127.0.0.1:8899
事件數：proc=2
暫時封鎖（0）：
限速（0）：
暫停登入（0）：
帳號保護（0）：
永久／網段封鎖（0）：
已切斷對外連線：無
連外管制：未啟用
已鎖定帳號：無
待審（0）
----- doctor -----
===== Charter Shield Doctor 自我檢查 =====
PASS Python 3.13.5
PASS 規則文件與 38 個執行檔的 SHA-256 綁定一致（含安裝時釘選的文件雜湊）
PASS nftables
PASS 設定檔有效，模式 monitor
PASS 程式檔權限正確（root 擁有，他人不可寫）
PASS 管理者白名單：10.0.2.2, 192.0.2.50
WARN 掛勾為 fail-open：憲盾停止時登入檢查會直接放行。可在設定檔把 hooks.fail_mode 改為 closed；屆時白名單、本機與監看模式仍放行，nginx 請改用 deploy/nginx-shield-failclosed.conf
PASS PAM 掛勾已接上：ashield-pam
PASS 密碼指紋金鑰權限正確
PASS 紀錄金鑰權限正確
PASS 回呼金鑰權限正確
PASS 狀態目錄權限正確
PASS sshd 僅允許金鑰登入（已關閉密碼登入）；分散式攻擊模式的密碼鎖定對金鑰登入不適用
WARN 目前是監看模式，不會實際封鎖
WARN 找不到任何網頁存取紀錄
PASS HMAC 紀錄鏈完整（44 筆）
PASS charter-shield 服務執行中
PASS nft 規則表 inet charter_shield 存在
PASS 事件來源：sshd:journald, syn-capture, attrib:fanotify, proc:netlink, files, outbound:nft, hardware:fanotify, hook:socket, http_unix:/run/charter-shield/auth.sock, http:127.0.0.1:8899
WARN 網頁服務帳號的連外管制未啟用
PASS auth_request Unix socket（SO_PEERCRED）：/run/charter-shield/auth.sock
WARN 舊版 TCP auth_request 127.0.0.1:8899 仍啟用（本機其他帳號可呼叫，建議移轉至 Unix socket /run/charter-shield/auth.sock 後關閉 http_listen）
PASS 反向代理 / CDN 支援未啟用（直連模式）
PASS 門檻隨機偏移已啟用（±20%，雜湊 0cf39a4fac7730cb）
WARN 權限拆分未啟用（目前以單一 root 行程執行；可啟用 charter-shield-helper.service 拆分特權）
PASS 電壓介面：核心 lockdown：integrity
PASS msr 模組封鎖：已設定（/etc/modprobe.d/charter-shield-msr.conf）
PASS msr 模組目前未載入
PASS /dev/cpu/*/msr：不存在
PASS CPU：AuthenticAMD｜QEMU TCG CPU version 2.5+｜微碼 0x1000065｜虛擬機
PASS Plundervolt 緩解（INTEL-SA-00289）：不適用，Plundervolt（INTEL-SA-00289）針對 Intel 處理器
WARN EDAC：找不到 /sys/devices/system/edac/mc/*/ce_count，無法偵測 Rowhammer 跡象（沒有 ECC 記憶體或驅動未載入）
PASS 可疑程序監看（perf 計數器）：未啟用（預設關閉；可在設定檔開啟 hardware.perfmon.enabled）
DOCTOR SUMMARY pass=26 warn=7 fail=0
----- verify-log -----
OK 44 筆紀錄驗證通過 head=44:6ee05f9f700c98b907ed4e3bee0dcf6ec592cf485b3f23d46a958c45e9279cfb
----- events -----
#1 2026-12-30T09:07:57Z hardware_baseline {"msr_loaded": false, "edac": false, "boot_files": ["/boot/grub/grub.cfg", "/etc/default/grub", "/etc/default/grub.d/10_cloud.cfg", "/etc/default/grub.d/15_timeout.cfg", "/etc/default/grub.d/zz-charter-shield-lockdown.cfg"]}
#2 2026-12-30T09:07:58Z started {"version": "0.7.0", "mode": "enforce", "sources": ["sshd:journald", "web:/var/log/nginx/access.log", "syn-capture", "attrib:fanotify", "proc:netlink", "files", "outbound:nft", "hardware:fanotify", "hook:socket", "http_unix:/run/charter-shield/auth.sock", "http:127.0.0.1:8899"], "integrity_errors": [], "jitter_enabled": false, "jitter_hash": "", "constitution": "5b0463fe009a85f1aa7e979980c846a5e41123db65202aa4a84e0bada9a0a15c", "config": "97e45b2a0dc09f912f7959c97ef3f8f91dc7bf9dc9790dc87748759e1c226589"}
#3 2026-12-30T09:08:02Z stopped {}
#4 2026-12-30T09:08:05Z hardware_baseline {"msr_loaded": false, "edac": false, "boot_files": ["/boot/grub/grub.cfg", "/etc/default/grub", "/etc/default/grub.d/10_cloud.cfg", "/etc/default/grub.d/15_timeout.cfg", "/etc/default/grub.d/zz-charter-shield-lockdown.cfg"]}
#5 2026-12-30T09:08:05Z started {"version": "0.7.0", "mode": "enforce", "sources": ["sshd:journald", "web:/run/ashield-lab/access.log", "syn-capture", "attrib:fanotify", "proc:netlink", "files", "outbound:nft", "hardware:fanotify", "hook:socket", "http_unix:/run/charter-shield/auth.sock", "http:127.0.0.1:8899"], "integrity_errors": [], "jitter_enabled": false, "jitter_hash": "", "constitution": "5b0463fe009a85f1aa7e979980c846a5e41123db65202aa4a84e0bada9a0a15c", "config": "79dbb7b6f3516c8e7dc3d2e43d0cb2de05ebdd35fa21f34dd1a2152dcea74302"}
#6 2026-12-30T09:08:11Z detection {"mode": "enforce", "rule": "trap_path", "reason": "碰到陷阱路徑：正常使用者不會連到這裡", "evidence": {"path": "/.shield-trap/probe"}, "ts": 1798621691.5913405, "src": "203.0.113.100", "action": "temp_ban", "proposals": []}
#7 2026-12-30T09:08:11Z executed {"action": "temp_ban", "target": "203.0.113.100", "ref": 6, "mode": "enforce", "by": "auto", "at": 1798621691.609166, "until": 1798622591.609166, "seconds": 900, "hook_only": true, "via_proxy": true}
#8 2026-12-30T09:08:11Z violation {"subject": "203.0.113.100", "bit": 4, "rule": "trap_path", "ref": 6, "reason": "碰到陷阱路徑：正常使用者不會連到這裡", "v": 55, "at": 1798621691.6222618}
#9 2026-12-30T09:08:18Z proxy_spoof {"src": "192.0.2.20", "reason": "untrusted_peer_forwarding_header"}
#10 2026-12-30T09:08:18Z detection {"mode": "enforce", "rule": "trap_path", "reason": "碰到陷阱路徑：正常使用者不會連到這裡", "evidence": {"path": "/.shield-trap/spoof"}, "ts": 1798621698.877178, "src": "192.0.2.20", "action": "temp_ban", "proposals": []}
#11 2026-12-30T09:08:18Z executed {"action": "temp_ban", "target": "192.0.2.20", "ref": 10, "mode": "enforce", "by": "auto", "at": 1798621698.9065707, "until": 1798622598.9065707, "seconds": 900, "hook_only": true, "via_proxy": true}
#12 2026-12-30T09:08:18Z violation {"subject": "192.0.2.20", "bit": 4, "rule": "trap_path", "ref": 10, "reason": "碰到陷阱路徑：正常使用者不會連到這裡", "v": 55, "at": 1798621698.9177587}
#13 2026-12-30T09:08:22Z proxy_bad_header {"src": "192.0.2.10", "reason": "畸形 X-Forwarded-For 位址：not-a-valid-ip"}
#14 2026-12-30T09:08:52Z stopped {}
#15 2026-12-30T09:08:55Z hardware_baseline {"msr_loaded": false, "edac": false, "boot_files": ["/boot/grub/grub.cfg", "/etc/default/grub", "/etc/default/grub.d/10_cloud.cfg", "/etc/default/grub.d/15_timeout.cfg", "/etc/default/grub.d/zz-charter-shield-lockdown.cfg"]}
#16 2026-12-30T09:08:55Z started {"version": "0.7.0", "mode": "enforce", "sources": ["sshd:journald", "web:/run/ashield-lab/access.log", "syn-capture", "attrib:fanotify", "proc:netlink", "files", "outbound:nft", "hardware:fanotify", "hook:socket", "http_unix:/run/charter-shield/auth.sock", "http:127.0.0.1:8899"], "integrity_errors": [], "jitter_enabled": true, "jitter_hash": "0cf39a4fac7730cb", "constitution": "5b0463fe009a85f1aa7e979980c846a5e41123db65202aa4a84e0bada9a0a15c", "config": "4ed0586d773a657fa33096d09172c55fe31eca188c7effd62ca7ebfa9efe401a"}
#17 2026-12-30T09:09:02Z detection {"mode": "enforce", "rule": "web_probe", "reason": "漏洞探測：286 秒內探測 3 個不同的敏感路徑（門檻 3）", "evidence": {"hits": 3, "paths": ["/.env", "/.git/config", "/phpmyadmin/"]}, "ts": 1798621742.787, "src": "2001:db8:7777:1::/64", "action": "temp_ban", "proposals": []}
#18 2026-12-30T09:09:02Z executed {"action": "temp_ban", "target": "2001:db8:7777:1::/64", "ref": 17, "mode": "enforce", "by": "auto", "at": 1798621742.8264089, "until": 1798622642.8264089, "seconds": 900}
#19 2026-12-30T09:09:02Z violation {"subject": "2001:db8:7777:1::/64", "bit": 4, "rule": "web_probe", "ref": 17, "reason": "漏洞探測：286 秒內探測 3 個不同的敏感路徑（門檻 3）", "v": 55, "at": 1798621742.9035573}
#20 2026-12-30T09:09:06Z released {"target": "2001:db8:7777:1::/64", "what": ["ban"], "mode": "enforce", "by": "root"}
#21 2026-12-30T09:09:09Z detection {"mode": "enforce", "rule": "portscan", "reason": "連接埠掃描：62 秒內碰了 18 個不同的埠（門檻 18）", "evidence": {"ports": 18, "sample": [20000, 20001, 20002, 20003, 20004, 20005, 20006, 20007, 20008, 20009], "handshake_confirmed": false}, "ts": 1798621749.517818, "src": "198.51.100.188", "action": "rate_limit", "proposals": []}
#22 2026-12-30T09:09:09Z executed {"action": "rate_limit", "target": "198.51.100.188", "ref": 21, "mode": "enforce", "by": "auto", "at": 1798621749.5972507, "until": 1798622349.5972507, "seconds": 600}
#23 2026-12-30T09:09:09Z violation {"subject": "198.51.100.188", "bit": 4, "rule": "portscan", "ref": 21, "reason": "連接埠掃描：62 秒內碰了 18 個不同的埠（門檻 18）", "v": 55, "at": 1798621749.6541011}
#24 2026-12-30T09:09:14Z released {"target": "198.51.100.188", "what": ["slow"], "mode": "enforce", "by": "root"}
#25 2026-12-30T09:09:18Z requested {"id": "01ede8", "action": "perm_ban", "target": "198.51.100.190/32", "targets": ["198.51.100.190/32"], "count": 1, "target_type": "ip4", "created_at": 1798621758.9837391, "reason": "post-rotation event", "ref": null, "by": "root", "evidence": {}, "phrase": "批准 01ede8 198.51.100.190/32", "expires": 1798625358.9837391}
#26 2026-12-30T09:09:24Z denied {"id": "01ede8", "action": "perm_ban", "target": "198.51.100.190/32", "by": "root", "reason": "人工拒絕"}
#27 2026-12-30T09:09:26Z requested {"id": "b17fd6", "action": "ssh_keys_only", "target": "sshd", "targets": ["sshd"], "count": 1, "target_type": "ssh_keys_only", "created_at": 1798621766.8773272, "reason": "管理者請求關閉 SSH 密碼登入、改為僅金鑰登入（已確認管理者公鑰：root(1把)）", "ref": null, "by": "root", "evidence": {}, "phrase": "批准 b17fd6 sshd", "expires": 1798625366.8773272}
#28 2026-12-30T09:09:30Z denied {"id": "b17fd6", "action": "ssh_keys_only", "target": "sshd", "by": "root", "reason": "人工拒絕"}
#29 2026-12-30T09:09:32Z requested {"id": "c7fbc6", "action": "perm_ban", "target": "198.51.100.191/32", "targets": ["198.51.100.191/32"], "count": 1, "target_type": "ip4", "created_at": 1798621772.184357, "reason": "summary test 1", "ref": null, "by": "root", "evidence": {}, "phrase": "批准 c7fbc6 198.51.100.191/32", "expires": 1798625372.184357}
#30 2026-12-30T09:09:34Z requested {"id": "70a536", "action": "perm_ban", "target": "198.51.100.192/32", "targets": ["198.51.100.192/32"], "count": 1, "target_type": "ip4", "created_at": 1798621774.02573, "reason": "summary test 2", "ref": null, "by": "root", "evidence": {}, "phrase": "批准 70a536 198.51.100.192/32", "expires": 1798625374.02573}
#31 2026-12-30T09:09:39Z denied {"id": "c7fbc6", "action": "perm_ban", "target": "198.51.100.191/32", "by": "root", "reason": "人工拒絕"}
#32 2026-12-30T09:09:41Z denied {"id": "70a536", "action": "perm_ban", "target": "198.51.100.192/32", "by": "root", "reason": "人工拒絕"}
#33 2026-12-30T09:25:21Z stopped {}
#34 2026-12-30T10:00:05Z hardware_baseline {"msr_loaded": false, "edac": false, "boot_files": ["/boot/grub/grub.cfg", "/etc/default/grub", "/etc/default/grub.d/10_cloud.cfg", "/etc/default/grub.d/15_timeout.cfg", "/etc/default/grub.d/zz-charter-shield-lockdown.cfg"]}
#35 2026-12-30T10:00:05Z started {"version": "0.7.0", "mode": "enforce", "sources": ["sshd:journald", "syn-capture", "attrib:fanotify", "proc:netlink", "files", "outbound:nft", "hardware:fanotify", "hook:socket", "http_unix:/run/charter-shield/auth.sock", "http:127.0.0.1:8899"], "integrity_errors": [], "jitter_enabled": true, "jitter_hash": "0cf39a4fac7730cb", "constitution": "5b0463fe009a85f1aa7e979980c846a5e41123db65202aa4a84e0bada9a0a15c", "config": "4ed0586d773a657fa33096d09172c55fe31eca188c7effd62ca7ebfa9efe401a"}
#36 2026-12-30T10:14:15Z stopped {}
#37 2026-12-30T10:14:18Z hardware_baseline {"msr_loaded": false, "edac": false, "boot_files": ["/boot/grub/grub.cfg", "/etc/default/grub", "/etc/default/grub.d/10_cloud.cfg", "/etc/default/grub.d/15_timeout.cfg", "/etc/default/grub.d/zz-charter-shield-lockdown.cfg"]}
#38 2026-12-30T10:14:18Z started {"version": "0.7.1", "mode": "enforce", "sources": ["sshd:journald", "syn-capture", "attrib:fanotify", "proc:netlink", "files", "outbound:nft", "hardware:fanotify", "hook:socket", "http_unix:/run/charter-shield/auth.sock", "http:127.0.0.1:8899"], "integrity_errors": [], "jitter_enabled": true, "jitter_hash": "0cf39a4fac7730cb", "constitution": "8196e0e68a7bd771bca14b9927fb0817fab91aad4d10a35fffd712dc41676a13", "config": "4ed0586d773a657fa33096d09172c55fe31eca188c7effd62ca7ebfa9efe401a"}
#39 2026-12-30T10:14:51Z stopped {}
#40 2026-12-30T10:14:53Z hardware_baseline {"msr_loaded": false, "edac": false, "boot_files": ["/boot/grub/grub.cfg", "/etc/default/grub", "/etc/default/grub.d/10_cloud.cfg", "/etc/default/grub.d/15_timeout.cfg", "/etc/default/grub.d/zz-charter-shield-lockdown.cfg"]}
#41 2026-12-30T10:14:53Z started {"version": "0.7.1", "mode": "enforce", "sources": ["sshd:journald", "syn-capture", "attrib:fanotify", "proc:netlink", "files", "outbound:nft", "hardware:fanotify", "hook:socket", "http_unix:/run/charter-shield/auth.sock", "http:127.0.0.1:8899"], "integrity_errors": [], "jitter_enabled": true, "jitter_hash": "0cf39a4fac7730cb", "constitution": "8196e0e68a7bd771bca14b9927fb0817fab91aad4d10a35fffd712dc41676a13", "config": "4ed0586d773a657fa33096d09172c55fe31eca188c7effd62ca7ebfa9efe401a"}
#42 2026-12-30T10:14:58Z stopped {}
#43 2026-12-30T10:15:00Z hardware_baseline {"msr_loaded": false, "edac": false, "boot_files": ["/boot/grub/grub.cfg", "/etc/default/grub", "/etc/default/grub.d/10_cloud.cfg", "/etc/default/grub.d/15_timeout.cfg", "/etc/default/grub.d/zz-charter-shield-lockdown.cfg"]}
#44 2026-12-30T10:15:01Z started {"version": "0.7.1", "mode": "monitor", "sources": ["sshd:journald", "syn-capture", "attrib:fanotify", "proc:netlink", "files", "outbound:nft", "hardware:fanotify", "hook:socket", "http_unix:/run/charter-shield/auth.sock", "http:127.0.0.1:8899"], "integrity_errors": [], "jitter_enabled": true, "jitter_hash": "0cf39a4fac7730cb", "constitution": "8196e0e68a7bd771bca14b9927fb0817fab91aad4d10a35fffd712dc41676a13", "config": "619cd4bf4af33a54c823ed94e7c86b8a167d188eb3bf46b6d4ebfb96204518dc"}
```

註：這次預演時程式版本仍是 0.7.1，因為 0.8.0 只加入工具包，沒有改偵測邏輯。移除步驟在 PAM 設定仍存在時拒絕執行，服務維持執行中。這是安裝腳本避免鎖住登入的保護。
