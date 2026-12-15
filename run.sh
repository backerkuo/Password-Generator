#!/usr/bin/env bash
# 以本機 HTTP 伺服器啟動密碼產生器（Ubuntu / Linux）。
# 用法：
#   ./run.sh          # 預設連接埠 8787
#   ./run.sh 8788     # 指定連接埠
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

PORT="${1:-8787}"

if ! [[ "$PORT" =~ ^[0-9]+$ ]]; then
  echo "連接埠必須是數字，例如：./run.sh 8788" >&2
  exit 1
fi

PORT=$((10#$PORT))
if (( PORT < 1 || PORT > 65535 )); then
  echo "連接埠必須介於 1 到 65535，例如：./run.sh 8788" >&2
  exit 1
fi

PYTHON_BIN=""
if command -v python3 >/dev/null 2>&1; then
  PYTHON_BIN="python3"
elif command -v python >/dev/null 2>&1 && python -c 'import sys; raise SystemExit(0 if sys.version_info[0] == 3 else 1)' >/dev/null 2>&1; then
  PYTHON_BIN="python"
fi

if [[ -z "$PYTHON_BIN" ]]; then
  echo "找不到 Python 3。請先安裝：" >&2
  echo "  sudo apt install python3" >&2
  exit 1
fi

URL="http://localhost:$PORT/"

echo ""
echo "  密碼產生器"
echo "  $URL"
echo "  按 Ctrl+C 結束。"
echo ""

open_browser() {
  if command -v xdg-open >/dev/null 2>&1; then
    xdg-open "$1" >/dev/null 2>&1 || true
  elif command -v gio >/dev/null 2>&1; then
    gio open "$1" >/dev/null 2>&1 || true
  elif command -v sensible-browser >/dev/null 2>&1; then
    sensible-browser "$1" >/dev/null 2>&1 || true
  fi
}

# 稍等片刻再開瀏覽器，避免伺服器還沒準備好。
( sleep 0.7; open_browser "$URL" ) &

exec "$PYTHON_BIN" -m http.server "$PORT" --bind 127.0.0.1
