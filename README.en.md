# Charter Shield (憲盾) v0.5.0

[![CI](https://github.com/numenaslan-cell/charter-shield/actions/workflows/ci.yml/badge.svg)](https://github.com/numenaslan-cell/charter-shield/actions/workflows/ci.yml)

[繁體中文](README.md)

Host-based defense for Linux servers against automated and AI-agent-driven attacks: fast scanning, password spraying, brute force, web probing and post-compromise behavior. It reuses three ideas from [Messiahs](https://github.com/numenaslan-cell/Messiahs): rules bound to code by SHA-256, a human approval gate for high-risk actions, and an HMAC-chained audit log.

發起與構想：陳嗣傑 Messiah D（GitHub @numenaslan-cell）。AI 協助實作。
(Initiated and conceived by Messiah D. Implemented with AI assistance.)

## Status

> Prototype. Tested only by its developers on one Debian 13 VM. No independent review and no false-positive measurement on real traffic. Start in monitor mode.

- The rules in CONSTITUTION.md are a draft awaiting the initiator's approval.
- Timing rules are heuristics. They do not prove that an attacker is an AI agent.
- CLI output and detailed docs are in Traditional Chinese. See [TEST_REPORT.md](TEST_REPORT.md) and [REVIEW.md](REVIEW.md).

## Quickstart (monitor first)

Requires Debian 12+, systemd, Python 3.11+ and nftables.

```
sudo ./install.sh install --allow <your admin IP> --admin <your account> --monitor
sudo charter-shield events                  # watch for false positives
sudoedit /etc/charter-shield/config.json    # set "mode" to "enforce"
sudo systemctl restart charter-shield
```

The config file holds overrides only; see `config/default.json`. Remove with `sudo ./install.sh uninstall`.

## Detection

| Rule | Default threshold | Automatic | Proposed for approval |
|---|---|---|---|
| spray_single | ≥5 accounts from one source in 300s, ≤3 tries each | temp ban | |
| bruteforce | ≥10 failures in 300s | temp ban | |
| slow_bruteforce | leaky bucket >10, or ≥12 failures in 6h | temp ban | |
| ultra_slow | ≥10 failures in 7 days spanning >3h | temp ban | |
| lockout_guard | ≥3 failures on one account in 900s | hold, then ban | |
| spray_distributed | ≥15 accounts from ≥3 sources in 600s | temp ban | block subnet |
| spray_cadence | ≥20 fast failures across sources | log | |
| account_guard | one account tried from ≥2 sources (sync hook) | guard account | |
| success_after_attack | successful login after an attack | temp ban | lock account |
| portscan / slow_portscan | 15 ports in 60s / 40 in 1h | temp ban | |
| web_404 / slow_web_404 | 10–25 distinct 403/404 paths in 60s / 60 in 1h | rate limit, ban | |
| web_probe | ≥3 sensitive paths in 300s | temp ban | |
| agent_signature | known ARTEX user agent or probe path | temp ban | |
| forged_ua | claimed crawler outside its ranges (off until configured) | temp ban | |
| tempo_fast (heuristic) | ≥100 requests in 10s | rate limit | |
| tempo_regular / tempo_sustained (heuristic) | machine-like timing | log | |
| no_backoff, robots, bad_protocol, admin_probe | repeated abuse signals | log | |
| trap_path, honey_account | one touch of a decoy | temp ban | |
| honey_cred | use of a decoy credential | temp ban | permanent ban |
| reverse_shell, tunnel | suspicious command line or process | log | kill process |
| web_spawn | web service spawns a shell or tool | log | kill process, cut egress |
| web_outbound | web account opens an outbound connection | log | cut egress |
| webshell_file | new script file in a web root | log | cut egress |

## Approval model

- Automatic actions (log, rate limit, temp ban, login hold, account guard) last at most 24 hours.
- Permanent bans, subnet blocks, killing processes, locking accounts, egress changes and cleanup need a human. Configuration cannot automate them.
- Approve with `charter-shield approve <id>` and type the exact phrase `批准 <id> <target>`. A mismatch, denial or timeout means nothing runs. Invisible and look-alike characters are shown escaped.
- Safety checks run at request and execution time: allowlisted and local addresses, admin accounts and core processes are protected.

## Other features

- Synchronous login hooks for PAM/sshd and nginx `auth_request` (`deploy/`), with Python, Node and PHP examples in `examples/`. The installer does not modify PAM or nginx.
- Six-bit trust lights per source (APPENDIX-6BIT.md), inspected with `lights` and restored with `waive`.
- Distributed-attack ("storm") mode, per-account failure budget, strict SSH mode and nft SSH rate limiting.
- In-memory HMAC fingerprints to recognize clients stuck on an old password.
- Optional default-deny egress for web accounts, with a learning mode.
- Decoy paths, accounts and credentials.

## Hardware checks (0.5)

- `doctor` reports kernel lockdown, whether the msr module is blacklisted in modprobe.d, whether msr is loaded or built in, whether `/dev/cpu/*/msr` exists, CPU vendor and microcode revision, whether the Plundervolt (INTEL-SA-00289) mitigation can be confirmed, and whether EDAC corrected-error counters are readable. When information is missing it says "cannot determine" or "cannot detect".
- `charter-shield hardware --harden` writes `/etc/modprobe.d/charter-shield-msr.conf` so msr is not loaded from the next boot. It does not overwrite existing files. By default it does not change boot settings; with `--lockdown` it also writes `/etc/default/grub.d/zz-charter-shield-lockdown.cfg` and runs `update-grub`, enabling lockdown=integrity after reboot. That boot-setting change is logged by the hardware checks and raises an approval request. The blacklist has no effect when msr is built into the kernel.
- The Plundervolt mitigation is a BIOS lock of the voltage interface at boot, and Linux offers no way to confirm it without reading MSRs. It is reported as "cannot determine" even on bare-metal Intel hosts, and likewise inside VMs, where the visible microcode comes from the host.
- When ECC corrected errors rise by `hardware.edac_spike_threshold` within `hardware.edac_window_seconds`, a `hardware_alert` entry is written to the HMAC log.
- Loading the msr module, opening `/dev/cpu/*/msr`, or changing boot settings (`/etc/default/grub`, `/etc/default/grub.d`, `/boot/grub/grub.cfg`, `/boot/grub2/grub.cfg`, `/etc/kernel/cmdline`) creates a `review_hardware` approval request (approving only records acknowledgement and changes nothing) and turns off appendix bit 4 for the attributed subject. The subject is the source IP of the SSH session that owns the process, otherwise `proc:PID@start`, or `local:unknown` when no process was recorded.
- Boot-setting changes are watched with fanotify, which records the writing process. On the tested Debian 13 kernel, fanotify delivered no open events for character devices such as `/dev/cpu/*/msr`, so `/proc/*/fd` is scanned every `hardware.poll_seconds` seconds for processes holding an MSR device open; opens shorter than the polling interval can be missed. msr module loads are detected from process exec events and `/sys/module/msr`; `modprobe -r` (unload) does not count. When no process is seen, the subject is `local:unknown`.
- SSH sessions from allowlisted admin or local addresses do not lower that address's lights; the event is recorded on the process instead, so admins are not locked out. Legitimate system updates also change boot settings and need human judgment.
- Optional "suspect process" monitor (off by default, `hardware.perfmon.enabled`): reads per-process hardware cache-miss and cache-reference counters through `perf_event_open`. When `samples` consecutive samples exceed both `min_misses_per_sec` and `min_miss_ratio`, it writes a `hardware_warn` entry to the HMAC log. It only records a warning: no light is lowered, no approval is requested and nothing is done automatically. Without a PMU (common in VMs and cloud hosts) it writes `hardware_warn` saying "cannot detect" at startup, and `doctor` reports the same.
- Limits of the suspect-process monitor: cache misses alone flag legitimate memory-heavy workloads; raising the thresholds reduces false positives but misses slower attacks. Attacks that hammer a single location can evade counter-based detection (see FlipShield, DRAMSec 2026; ANVIL, ASPLOS 2016). The default thresholds are not calibrated. This feature has only been unit-tested with fake counter data and has **not been tested on real hardware**.

## Limits

- **v0.7.0 hardening & migration**: migrate nginx `auth_request` from `127.0.0.1:8899` to the `SO_PEERCRED`-checked Unix socket (`/run/charter-shield/auth.sock`, see `deploy/nginx-shield-unix.conf`) and set `hooks.http_listen` to `""`. IPv6 sources are aggregated and banned by `/64` by default. Unconfirmed SYN-only scans are rate-limited only (never banned) to prevent spoofed-SYN framing. Cross-file HMAC log rotation, per-install threshold jitter (`jitter.enabled`), approval-flood coalescing/rate-limiting, privilege-split helper (`charter-shield helper`), and opt-in `charter-shield harden --ssh-keys-only` are included (when SSH password auth is disabled, storm mode's password lockout is moot).

- Sites behind a CDN or reverse proxy are supported when `proxy.enabled` is turned on with explicit `trusted_proxies` or `proxy.cloudflare.enabled` (see `deploy/nginx-proxy-realip.conf` and `deploy/nginx-shield-proxy.conf`). Enforcement happens at the nginx `auth_request` hook layer (and optionally via the Cloudflare API, off by default, token read from env var only, tested against a local mock only); proxy IPs are never nft-banned. Direct TCP sources (SSH, port scans) still use the peer IP.
- Lights do not expire by default; false positives need a manual `waive`.
- Attackers can keep storm mode active and block password logins from new locations. Keep key-based or console access.
- IPv6 detection and bans default to the `/64` prefix, so other addresses in the same `/64` are affected together. SYN-only scans that never complete a TCP handshake and never appear in an application log are rate-limited, not banned; a source that completed a handshake can still be banned.
- Privilege split is off by default, so the daemon still runs as one root process. Under `ProtectSystem=strict`, `ReadWritePaths` does not include all of `/etc`. Account lock rewrites the expiry field of the existing `/etc/shadow` in place; a crash during that write can leave the file incomplete. `audit.keep_files` is stored, but rotated log files are not deleted automatically, so the HMAC chain stays verifiable. Jitter is off by default.
- Signatures can be evaded and attacks below thresholds go unseen.
- Root can disable the daemon or rewrite the log.
- Tested on Debian 13 only.

### Hardware and root-privilege assumptions

Like Messiahs, Charter Shield assumes the hardware and operating system of the host are trustworthy.

- Physical access: someone who can take the machine, open it and modify hardware cannot be stopped by software. The 2022 Black Hat research on Starlink user terminals ([KULeuven-COSIC/Starlink-FI](https://github.com/KULeuven-COSIC/Starlink-FI)) soldered a chip onto a terminal the researchers owned and used a voltage fault to bypass secure boot. That requires physical access and cannot be done remotely.
- Hardware design flaws: problems burned into silicon that updates cannot fix are out of reach of software.
- Software voltage control (Plundervolt, CLKSCREW): requires root or kernel access. The hardware checks can only inspect and raise the bar for this path (lockdown, blacklisting the msr module, detecting opens of `/dev/cpu/*/msr`); they cannot guarantee stopping someone who already has root.
- Rowhammer: may be triggered without root. ECC memory in servers corrects most single-bit flips. Charter Shield can alert on spikes of corrected errors only when EDAC counters exist; otherwise it reports "cannot detect".
- Someone who already has root can stop these checks and alter modprobe settings or the log. The hardware checks raise the bar and leave records; they are not a hardware root of trust.

## Tests

```
python3 -m unittest discover -s tests
python3 tests/gaps.py
```

End-to-end tests in `sim/` are for disposable VMs only. After changing code run `python3 tools/bind.py`.

## License

Code: PolyForm Noncommercial 1.0.0 (LICENSE). Text of CONSTITUTION.md and APPENDIX-6BIT.md: CC BY-NC 4.0 (LICENSE-TEXT.md). Third-party content: THIRD_PARTY_NOTICES.md. © 2026 陳嗣傑 Messiah D


## Docker one-command trial

```
./try.sh
./try.sh --auto --en
./try.sh --ci
./try.sh --clean
```

This builds a local image and, in a throwaway container with no network, runs monitor mode, replays an SSH password spray and web probes, shows the lights and detections, and verifies the HMAC log chain. The container is given `NET_ADMIN` because the daemon creates its own nftables table at startup. With `--network none`, that table stays inside the container and does not change the host firewall.

Limits: this is not a real host deployment. The container has no systemd, journald, PAM, or host fanotify. Packet capture ignores loopback, and a container with no network has only loopback, so the trial does not replay a port scan. Monitor mode records actions and does not enforce bans.
