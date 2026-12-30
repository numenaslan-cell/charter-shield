#!/bin/bash
# 移除憲盾服務與規則。保留設定與紀錄，與 install.sh uninstall 相同。
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
[ "$(id -u)" = 0 ] || { echo "需要 root" >&2; exit 1; }
"$ROOT/install.sh" uninstall
echo "field-teardown done"
