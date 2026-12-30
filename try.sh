#!/bin/sh
# Charter Shield one-command Docker trial / 憲盾 Docker 一鍵試用
set -eu

IMAGE=charter-shield:local
MODE=interactive
LANGSEL=

usage() {
  cat <<'EOF'
Usage: ./try.sh [--auto | --ci] [--en | --zh] [--clean]

  (no option)  Build the image and run the guided demo
  --auto, --ci Run the same demo without prompts
  --en, --zh   Demo language
  --clean      Remove the locally built image
EOF
}

for arg in "$@"; do
  case "$arg" in
    --auto|--ci) MODE=auto ;;
    --en) LANGSEL=en ;;
    --zh) LANGSEL=zh ;;
    --clean) MODE=clean ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $arg" >&2; usage >&2; exit 2 ;;
  esac
done

if [ -z "$LANGSEL" ]; then
  case "${LC_ALL:-${LC_MESSAGES:-${LANG:-}}}" in
    zh*) LANGSEL=zh ;;
    *) LANGSEL=en ;;
  esac
fi

command -v docker >/dev/null 2>&1 || { echo "Docker is required." >&2; exit 1; }
docker info >/dev/null 2>&1 || { echo "Cannot reach the Docker daemon." >&2; exit 1; }

if [ "$MODE" = clean ]; then
  if docker image inspect "$IMAGE" >/dev/null 2>&1; then docker image rm "$IMAGE"; else echo "Nothing to clean up."; fi
  exit 0
fi

cd "$(dirname "$0")"
echo "Building $IMAGE locally..."
if ! OUT=$(docker build -t "$IMAGE" . 2>&1); then
  printf '%s\n' "$OUT" >&2
  echo "Docker build failed." >&2
  exit 1
fi

exec docker run --rm --network none --cap-add NET_ADMIN --security-opt no-new-privileges \
  "$IMAGE" python3 -u -B /opt/charter-shield-trial/trial.py --mode "$MODE" --lang "$LANGSEL"
