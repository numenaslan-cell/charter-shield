# 現場測試工具包

這組腳本用來在一台你自己的 Linux 主機上安裝、收集與移除憲盾。它不會租用主機，也不會替你註冊任何服務。

預設是監看模式：只記錄，不封鎖。

## 步驟

1. `sudo ./scripts/field-deploy.sh --allow <管理者IP>`
2. 讓主機跑一段時間，或自行產生測試流量。
3. `sudo ./scripts/field-collect.sh /tmp/charter-shield-field`
4. `python3 scripts/field-report.py /tmp/charter-shield-field/collect.txt -o field-report.md`
5. `sudo ./scripts/field-teardown.sh`

若要強制模式，部署時加 `--enforce`。先確認管理者可以用金鑰登入。

## 限制

- 只在 Debian 13 上測過。
- 實驗 VM 上的預演不是真實網際網路流量，不能當成誤判率。
- 收集結果不含金鑰與 `/etc/shadow`。

- `field-teardown.sh` 會呼叫 `install.sh uninstall`。若 `/etc/pam.d/` 仍有憲盾的 PAM 設定，移除會被拒絕，以免無法登入。請先移除該設定。
- 若設定檔已存在，部署只改其中的 `mode`，其他設定保留。
