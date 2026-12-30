#!/bin/bash
# 收集狀態、doctor 與 HMAC 驗證結果。不收集金鑰或 shadow。
set -euo pipefail
OUT=${1:-/tmp/charter-shield-field}
mkdir -p "$OUT"
{
  echo "collected_at=$(date -Is)"
  echo "hostname=$(hostname)"
  charter-shield status || true
  echo "----- doctor -----"
  charter-shield doctor || true
  echo "----- verify-log -----"
  charter-shield verify-log || true
  echo "----- events -----"
  charter-shield events -n 50 || true
} > "$OUT/collect.txt"
echo "wrote $OUT/collect.txt"
