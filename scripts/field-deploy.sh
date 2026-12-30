#!/bin/bash
# 在目標主機安裝憲盾，預設監看模式。不會對外連線，也不會租用主機。
# 用法：sudo ./scripts/field-deploy.sh [--enforce] --allow <管理者IP>
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
mode=monitor
args=()
while [ $# -gt 0 ]; do
  case "$1" in
    --enforce) mode=enforce; shift ;;
    --allow) args+=(--allow "$2"); shift 2 ;;
    *) echo "未知選項 $1" >&2; exit 2 ;;
  esac
done
[ "$(id -u)" = 0 ] || { echo "需要 root" >&2; exit 1; }
if [ "$mode" = monitor ]; then
  "$ROOT/install.sh" install --monitor "${args[@]}"
else
  "$ROOT/install.sh" install "${args[@]}"
fi

if [ -f /etc/charter-shield/config.json ]; then
  python3 -B - "$mode" <<'PY'
import json, sys
p = "/etc/charter-shield/config.json"
cfg = json.load(open(p))
cfg["mode"] = sys.argv[1]
json.dump(cfg, open(p, "w"), indent=2)
PY
  systemctl restart charter-shield || true
fi
echo "field-deploy done mode=$mode"
