#!/usr/bin/env bash
# اجرای سامانه هوشمند پیکربندی سوئیچ سیسکو
set -euo pipefail
cd "$(dirname "$0")"

HOST="${CSM_HOST:-0.0.0.0}"
PORT="${CSM_PORT:-8080}"

if [ ! -d ".venv" ] && [ "${CSM_SKIP_VENV:-0}" != "1" ]; then
  echo "▸ ساخت محیط مجازی…"
  python3 -m venv .venv
  ./.venv/bin/pip install --quiet --upgrade pip
  ./.venv/bin/pip install --quiet -r requirements.txt
fi

PY="python3"
[ -x ".venv/bin/python" ] && PY=".venv/bin/python"

echo "▸ سامانه روی http://${HOST}:${PORT} اجرا می‌شود"
exec "$PY" -m uvicorn app.main:app --host "$HOST" --port "$PORT" --no-server-header
