# Charter Shield (憲盾) v0.4.1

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

## Limits

- Not supported behind a CDN or reverse proxy.
- Lights do not expire by default; false positives need a manual `waive`.
- Attackers can keep storm mode active and block password logins from new locations. Keep key-based or console access.
- IPv6 detection and bans are per address. Spoofed SYNs can get a third party temporarily banned.
- Signatures can be evaded and attacks below thresholds go unseen.
- Root can disable the daemon or rewrite the log.
- Tested on Debian 13 only.

## Tests

```
python3 -m unittest discover -s tests
python3 tests/gaps.py
```

End-to-end tests in `sim/` are for disposable VMs only. After changing code run `python3 tools/bind.py`.

## License

Code: PolyForm Noncommercial 1.0.0 (LICENSE). Text of CONSTITUTION.md and APPENDIX-6BIT.md: CC BY-NC 4.0 (LICENSE-TEXT.md). Third-party content: THIRD_PARTY_NOTICES.md. © 2026 陳嗣傑 Messiah D
