#!/bin/bash
# Charter Shield 安裝腳本（Debian + systemd）
#   sudo ./install.sh install --allow <管理者IP或網段> [--allow ...] [--admin <帳號>] [--monitor]
#   sudo ./install.sh uninstall        # 移除服務、程式與防火牆規則；保留設定與紀錄
set -euo pipefail
SRC=$(cd "$(dirname "$0")" && pwd)
DST=/opt/charter-shield
[ "$(id -u)" = 0 ] || { echo "需要 root" >&2; exit 1; }
cmd=${1:-}; shift || true
case "$cmd" in
install)
  allow=(); admins=(); mode=enforce
  while [ $# -gt 0 ]; do
    case "$1" in
      --allow) allow+=("$2"); shift 2;;
      --admin) admins+=("$2"); shift 2;;
      --monitor) mode=monitor; shift;;
      *) echo "未知選項 $1" >&2; exit 2;;
    esac
  done
  [ ! -d /opt/agent-shield ] || { echo "偵測到舊版 /opt/agent-shield，請先用舊版 install.sh uninstall 移除" >&2; exit 1; }
  [ "$(cd "$SRC" && pwd -P)" != "$DST" ] || { echo "請從原始碼目錄執行安裝" >&2; exit 1; }
  for c in python3 nft systemctl; do command -v $c >/dev/null || { echo "缺少 $c" >&2; exit 1; }; done
  (cd "$SRC" && python3 -B -c 'import sys; from charter_shield import integrity; e=integrity.check(); print("\n".join(e)); sys.exit(1 if e else 0)') || { echo "雜湊核對失敗，不安裝" >&2; exit 1; }
  if [ -n "${SSH_CLIENT:-}" ]; then allow+=("${SSH_CLIENT%% *}"); fi
  install -d -m 700 /etc/charter-shield /var/lib/charter-shield
  if [ ! -f /etc/charter-shield/config.json ]; then
    (cd "$SRC" && umask 077 && python3 -B - "$mode" "${#allow[@]}" "${allow[@]}" "${admins[@]}" <<'PY'
import json, sys
from charter_shield import config
mode, n, rest = sys.argv[1], int(sys.argv[2]), sys.argv[3:]
over = {"mode": mode, "admin_allowlist": sorted(set(rest[:n])), "protected_accounts": sorted({"root", *rest[n:]})}
try:
    config.build(over)
except config.ConfigError as e:
    sys.exit(f"設定錯誤：{e}（請加 --allow）")
json.dump(over, open("/etc/charter-shield/config.json", "w"), indent=2)
PY
)
  else
    echo "沿用既有的 /etc/charter-shield/config.json"
  fi
  # 升級時保留舊的 PAM 輔助程式到新檔就位，避免空窗
  if [ -d "$DST" ]; then find "$DST" -type f ! -name charter-shield-pam -delete; fi
  install -d -o root -g root -m 755 "$DST" "$DST/charter_shield" "$DST/config" "$DST/deploy"
  install -m 644 "$SRC"/charter_shield/*.py "$DST/charter_shield/"
  install -m 644 "$SRC/config/default.json" "$DST/config/"
  for f in "$SRC"/deploy/*; do
    if [ "$(basename "$f")" = charter-shield-pam ]; then install -m 755 "$f" "$DST/deploy/"; else install -m 644 "$f" "$DST/deploy/"; fi
  done
  install -m 644 "$SRC/CONSTITUTION.md" "$SRC/APPENDIX-6BIT.md" "$SRC/install.sh" "$DST/"
  sha256sum "$DST/CONSTITUTION.md" | cut -d' ' -f1 > /etc/charter-shield/constitution.sha256
  chmod 600 /etc/charter-shield/constitution.sha256
  cat > /usr/local/bin/charter-shield <<'EOF'
#!/usr/bin/python3 -IB
import sys
sys.path.insert(0, "/opt/charter-shield")
from charter_shield.cli import main
sys.exit(main())
EOF
  chmod 755 /usr/local/bin/charter-shield
  if [ ! -e /usr/local/bin/agent-shield ] || [ -L /usr/local/bin/agent-shield ]; then ln -sfn /usr/local/bin/charter-shield /usr/local/bin/agent-shield; fi   # 舊名別名
  install -m 644 "$SRC/deploy/charter-shield.service" "$SRC/deploy/charter-shield-egress.service" "$SRC/deploy/charter-shield-helper.service" /etc/systemd/system/
  systemctl daemon-reload
  systemctl enable charter-shield charter-shield-egress >/dev/null 2>&1
  systemctl restart charter-shield
  for i in $(seq 1 30); do /usr/local/bin/charter-shield status >/dev/null 2>&1 && break; sleep 1; done
  /usr/local/bin/charter-shield doctor
  ;;
uninstall)
  if grep -qs charter-shield-pam /etc/pam.d/*; then echo "請先從 /etc/pam.d/ 移除憲盾的 PAM 設定，否則會無法登入" >&2; exit 1; fi
  systemctl disable --now charter-shield charter-shield-egress 2>/dev/null || true
  nft delete table inet charter_shield 2>/dev/null || true
  (cd "$DST" && python3 -B -c 'from charter_shield import config; from charter_shield.firewall import Egress; Egress(config.defaults()).apply({})') 2>/dev/null || true
  nft delete table inet charter_shield_egress 2>/dev/null || true
  [ "$(readlink /usr/local/bin/agent-shield || true)" = /usr/local/bin/charter-shield ] && rm -f /usr/local/bin/agent-shield
  rm -rf "$DST" /usr/local/bin/charter-shield /etc/systemd/system/charter-shield.service /etc/systemd/system/charter-shield-egress.service
  systemctl daemon-reload
  echo "已移除。設定與紀錄保留在 /etc/charter-shield 與 /var/lib/charter-shield。已鎖定的帳號請先用 unban 解除。"
  ;;
*) sed -n 2,4p "$0"; exit 2;;
esac
