# 第三方內容聲明

下列內容取自或改寫自第三方專案，仍依各自的原授權提供，不受本專案 PolyForm Noncommercial 授權的限制。授權全文在 licenses/。日期為台北時間。

## ThreatDefence/agentic-attack-detections
- https://github.com/ThreatDefence/agentic-attack-detections ，commit 9091cd1（2026-12-29）
- MIT，Copyright (c) 2026 ThreatDefence Pty Ltd and contributors。作者：ThreatDefence。
- 上游聲明這些規則多為實驗性，未對真實入侵流量驗證。

| 上游規則 | 本專案規則 |
|---|---|
| frameworks/artex/sigma/web/web_artex_user_agent.yml | agent_signature |
| frameworks/artex/sigma/web/web_artex_placeholder_probe_paths.yml | agent_signature |
| behaviors/sentinel/analytics/fixed-rhythm-password-spray.yaml | spray_cadence（改為跨來源、降低門檻）；spray_single 附記中位間隔 |
| frameworks/artex/sentinel/hunting/25-metronomic-request-rate-at-artex-noise-profile-rates.kql | tempo_sustained（改寫） |
| general/sigma/process_creation/proc_creation_lnx_web_service_spawns_shell_or_downloader.yml | web_spawn |
| general/sigma/process_creation/proc_creation_frp_or_nps_tunnel_client.yml | tunnel |
| frameworks/artex/sigma/file_event/file_event_artex_jsp_webshell_names.yml | webshell_file |
| tests/sigma/fixtures/ 中對應的 5 個檔案 | tests/fixtures/（原樣） |

## crowdsecurity/hub
- https://github.com/crowdsecurity/hub ，commit 1e479f3（2026-12-30）
- MIT，Copyright (c) 2025 CrowdSecurity。
- ssh-slow-bf 的漏桶參數與 ssh-time-based-bf「成功登入即清除」→ slow_bruteforce。
- http-probing 的相異路徑計數 → web_404；http-sensitive-files 的後綴比對方式 → web_probe。
- ssh-bf、iptables-scan-multi_ports、http-crawl-non_statics 僅作對照。
- 未收錄 hub-data.crowdsec.net 上的 sensitive_data.txt：該檔不在 repo 內，查不到授權。

## SigmaHQ/sigma
- https://github.com/SigmaHQ/sigma ，commit 7e5653f（2026-12-22）
- Detection Rule License (DRL) 1.1：https://github.com/SigmaHQ/Detection-Rule-License 。規則經改寫。

| 規則 | ID | 作者 | 本專案規則 |
|---|---|---|---|
| [Suspicious Web Server Child Process - Linux](https://github.com/SigmaHQ/sigma/blob/7e5653f/rules/linux/process_creation/proc_creation_lnx_susp_webserver_child_process.yml) | 818f7b24-0fba-4c49-a073-8b755573b9c7 | Florian Roth (Nextron Systems), Nasreddine Bencherchali (Nextron Systems) | web_spawn |
| [Suspicious Reverse Shell Command Line](https://github.com/SigmaHQ/sigma/blob/7e5653f/rules/linux/builtin/lnx_shell_susp_rev_shells.yml) | 738d9bcf-6999-4fdb-b4ac-3033037db8ab | Florian Roth (Nextron Systems) | reverse_shell |
| [Potential Netcat Reverse Shell Execution](https://github.com/SigmaHQ/sigma/blob/7e5653f/rules/linux/process_creation/proc_creation_lnx_netcat_reverse_shell.yml) | 7f734ed0-4f47-46c0-837f-6ee62505abd9 | @d4ns4n_, Nasreddine Bencherchali (Nextron Systems) | reverse_shell |
| [Potential Perl Reverse Shell Execution](https://github.com/SigmaHQ/sigma/blob/7e5653f/rules/linux/process_creation/proc_creation_lnx_perl_reverse_shell.yml) | 259df6bc-003f-4306-9f54-4ff1a08fa38e | @d4ns4n_, Nasreddine Bencherchali (Nextron Systems) | reverse_shell |
| [Potential PHP Reverse Shell](https://github.com/SigmaHQ/sigma/blob/7e5653f/rules/linux/process_creation/proc_creation_lnx_php_reverse_shell.yml) | c6714a24-d7d5-4283-a36b-3ffd091d5f7e | @d4ns4n_ | reverse_shell |
| [Python Reverse Shell Execution Via PTY And Socket Modules](https://github.com/SigmaHQ/sigma/blob/7e5653f/rules/linux/process_creation/proc_creation_lnx_python_reverse_shell.yml) | 32e62bc7-3de0-4bb1-90af-532978fe42c0 | @d4ns4n_, Nasreddine Bencherchali (Nextron Systems) | reverse_shell |
| [Communication To Ngrok Tunneling Service - Linux](https://github.com/SigmaHQ/sigma/blob/7e5653f/rules/linux/network_connection/net_connection_lnx_ngrok_tunnel.yml) | 19bf6fdb-7721-4f3d-867f-53467f6a5db6 | Florian Roth (Nextron Systems) | tunnel |
| [Communication To LocaltoNet Tunneling Service Initiated - Linux](https://github.com/SigmaHQ/sigma/blob/7e5653f/rules/linux/network_connection/net_connection_lnx_domain_localtonet_tunnel.yml) | c4568f5d-131f-4e78-83d4-45b2da0ec4f1 | Andreas Braathen (mnemonic.io) | tunnel |

## falcosecurity/rules
- https://github.com/falcosecurity/rules ，commit e7b066b（2026-10-22）
- Apache-2.0，Copyright (C) 2025 The Falco Authors。上游沒有 NOTICE 檔。
- 修改聲明：以下條件由本專案改寫為 Python，並有刪減。
  - rules/falco-sandbox_rules.yaml：Web Server Spawned Shell、Web Server Spawned Suspicious Child Process → web_spawn；Reverse Shell from Web Server → reverse_shell。未採用 "healthcheck"、"status" 等寬鬆排除條件，因為攻擊者可自行加上這些字。
  - rules/falco_rules.yaml：Redirect STDOUT/STDIN to Network Connection in Container → reverse_shell（改為檢查 shell 的 stdin 與 stdout）。

## danielmiessler/SecLists
- https://github.com/danielmiessler/SecLists ，commit 04314e6（2026-12-29）
- MIT，Copyright (c) 2018 Daniel Miessler。
- Discovery/Web-Content 的 common.txt、quickhits.txt、Common-DB-Backups.txt 中挑選 38 項 → web_probe 敏感檔清單；common.txt 抽 100 項 → sim/wordlist.txt。

## 未採用
ssh -R/-L/-D 的參數解析依 OpenSSH 手冊自行撰寫。沒有收錄 GPL、AGPL、Elastic License 2.0、無授權或需另行同意的內容。
