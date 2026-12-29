#!/bin/bash
# Agent Shield 安裝腳本（Debian + systemd）
#   sudo ./install.sh install --allow <管理者IP或網段> [--allow ...] [--admin <帳號>] [--monitor]
#   sudo ./install.sh uninstall        # 移除服務、程式與防火牆規則；保留設定與紀錄
set -euo pipefail
SRC=$(cd "$(dirname "$0")" && pwd)
DST=/opt/agent-shield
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
  for c in python3 nft systemctl; do command -v $c >/dev/null || { echo "缺少 $c" >&2; exit 1; }; done
  (cd "$SRC" && python3 -B -c 'import sys; from shield import integrity; e=integrity.check(); print("\n".join(e)); sys.exit(1 if e else 0)') || { echo "雜湊核對失敗，不安裝" >&2; exit 1; }
  if [ -n "${SSH_CLIENT:-}" ]; then allow+=("${SSH_CLIENT%% *}"); fi
  install -d -m 700 /etc/agent-shield /var/lib/agent-shield
  if [ ! -f /etc/agent-shield/config.json ]; then
    (cd "$SRC" && umask 077 && python3 -B - "$mode" "${#allow[@]}" "${allow[@]}" "${admins[@]}" <<'PY'
import json, sys
from shield import config
mode, n, rest = sys.argv[1], int(sys.argv[2]), sys.argv[3:]
over = {"mode": mode, "admin_allowlist": sorted(set(rest[:n])), "protected_accounts": sorted({"root", *rest[n:]})}
try:
    config.build(over)
except config.ConfigError as e:
    sys.exit(f"設定錯誤：{e}（請加 --allow）")
json.dump(over, open("/etc/agent-shield/config.json", "w"), indent=2)
PY
)
  else
    echo "沿用既有的 /etc/agent-shield/config.json"
  fi
  # 升級時保留舊的 PAM 輔助程式到新檔就位，避免空窗
  if [ -d "$DST" ]; then find "$DST" -type f ! -name agent-shield-pam -delete; fi
  install -d -m 755 "$DST" "$DST/shield" "$DST/config" "$DST/deploy"
  install -m 644 "$SRC"/shield/*.py "$DST/shield/"
  install -m 644 "$SRC/config/default.json" "$DST/config/"
  install -m 644 "$SRC"/deploy/* "$DST/deploy/"
  chmod 755 "$DST/deploy/agent-shield-pam"
  install -m 644 "$SRC/CONSTITUTION.md" "$SRC/APPENDIX-6BIT.md" "$SRC/install.sh" "$DST/"
  sha256sum "$DST/CONSTITUTION.md" | cut -d' ' -f1 > /etc/agent-shield/constitution.sha256
  chmod 600 /etc/agent-shield/constitution.sha256
  cat > /usr/local/bin/agent-shield <<'EOF'
#!/usr/bin/python3 -IB
import sys
sys.path.insert(0, "/opt/agent-shield")
from shield.cli import main
sys.exit(main())
EOF
  chmod 755 /usr/local/bin/agent-shield
  install -m 644 "$SRC/deploy/agent-shield.service" "$SRC/deploy/agent-shield-egress.service" /etc/systemd/system/
  systemctl daemon-reload
  systemctl enable agent-shield agent-shield-egress >/dev/null 2>&1
  systemctl restart agent-shield
  for i in $(seq 1 30); do [ -S /run/agent-shield/ctl.sock ] && break; sleep 1; done
  /usr/local/bin/agent-shield doctor
  ;;
uninstall)
  if grep -qs agent-shield-pam /etc/pam.d/*; then echo "請先從 /etc/pam.d/ 移除憲盾的 PAM 設定，否則會無法登入" >&2; exit 1; fi
  systemctl disable --now agent-shield agent-shield-egress 2>/dev/null || true
  nft delete table inet agent_shield 2>/dev/null || true
  (cd "$DST" && python3 -B -c 'from shield import config; from shield.firewall import Egress; Egress(config.defaults()).apply({})') 2>/dev/null || true
  nft delete table inet agent_shield_egress 2>/dev/null || true
  rm -rf "$DST" /usr/local/bin/agent-shield /etc/systemd/system/agent-shield.service /etc/systemd/system/agent-shield-egress.service
  systemctl daemon-reload
  echo "已移除。設定與紀錄保留在 /etc/agent-shield 與 /var/lib/agent-shield。已鎖定的帳號請先用 unban 解除。"
  ;;
*) sed -n 2,4p "$0"; exit 2;;
esac
