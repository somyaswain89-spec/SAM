#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PYTHON="$ROOT/.venv/bin/python"
ALEMBIC="$ROOT/.venv/bin/alembic"
UVICORN="$ROOT/.venv/bin/uvicorn"
if [[ ! -x "$PYTHON" || ! -x "$ALEMBIC" || ! -x "$UVICORN" ]] \
  && [[ -x "$ROOT/.venv-py312/bin/python" ]]; then
  PYTHON="$ROOT/.venv-py312/bin/python"
  ALEMBIC="$ROOT/.venv-py312/bin/alembic"
  UVICORN="$ROOT/.venv-py312/bin/uvicorn"
fi
VITE="$ROOT/frontend/node_modules/.bin/vite"
ESBUILD="$ROOT/frontend/node_modules/.bin/esbuild"
FRONTEND_DIST="$ROOT/frontend/dist/index.html"
LOCAL_DIR="$ROOT/.sam-local"
DATABASE_URL="sqlite:///$LOCAL_DIR/sam-qa.db"
API_PID=""
VITE_PID=""

if [[ ! -x "$PYTHON" || ! -x "$ALEMBIC" || ! -x "$UVICORN" ]]; then
  echo "Python dependencies are missing. Run: uv sync --locked --extra dev" >&2
  exit 1
fi
USE_VITE=false
USE_STATIC_BUNDLE=false
if [[ -x "$VITE" ]] && command -v node >/dev/null 2>&1; then
  if node -e 'require("rollup")' >/dev/null 2>&1; then
    USE_VITE=true
  elif [[ -x "$ESBUILD" ]]; then
    USE_STATIC_BUNDLE=true
  fi
elif [[ -x "$ESBUILD" ]] && command -v node >/dev/null 2>&1; then
  USE_STATIC_BUNDLE=true
elif [[ ! -f "$FRONTEND_DIST" ]]; then
  echo "Node.js is unavailable and no built frontend exists. Install Node.js and run: npm --prefix frontend ci && npm --prefix frontend run build" >&2
  exit 1
fi
if ! command -v curl >/dev/null 2>&1; then
  echo "curl is required for local readiness checks." >&2
  exit 1
fi

mkdir -p "$LOCAL_DIR/uploads"
umask 077
chmod 700 "$LOCAL_DIR" "$LOCAL_DIR/uploads"
if [[ -z "${SAM_ADMIN_PASSWORD:-}" ]]; then
  if [[ -r "$LOCAL_DIR/admin-password" ]]; then
    SAM_ADMIN_PASSWORD="$(<"$LOCAL_DIR/admin-password")"
  else
    SAM_ADMIN_PASSWORD="$("$PYTHON" -c 'import secrets; print(secrets.token_urlsafe(24))')"
    printf '%s' "$SAM_ADMIN_PASSWORD" > "$LOCAL_DIR/admin-password"
  fi
fi
if [[ -z "${SAM_TOKEN_SECRET:-}" ]]; then
  if [[ -r "$LOCAL_DIR/token-secret" ]]; then
    SAM_TOKEN_SECRET="$(<"$LOCAL_DIR/token-secret")"
  else
    SAM_TOKEN_SECRET="$("$PYTHON" -c 'import secrets; print(secrets.token_urlsafe(48))')"
    printf '%s' "$SAM_TOKEN_SECRET" > "$LOCAL_DIR/token-secret"
  fi
fi
export APP_ENV=development
export SAM_MODE=qa
export DATABASE_URL
export SAM_ADMIN_EMAIL="${SAM_ADMIN_EMAIL:-admin@sam.local}"
export SAM_ADMIN_PASSWORD
export SAM_TOKEN_SECRET
export COOKIE_SECURE=false
export CORS_ORIGINS="http://127.0.0.1:5173"
export LOAD_SAMPLE_DATA=true
export CELERY_TASK_ALWAYS_EAGER=true
export UPLOAD_DIR="$LOCAL_DIR/uploads"
if [[ "$USE_STATIC_BUNDLE" == true ]]; then
  mkdir -p "$ROOT/frontend/dist/assets"
  "$ESBUILD" "$ROOT/frontend/src/main.tsx" --bundle --format=esm --outdir="$ROOT/frontend/dist/assets" --entry-names=app --define:import.meta.env.VITE_API_ROOT='"/api/v1"'
  cat > "$ROOT/frontend/dist/index.html" <<'HTML'
<!doctype html>
<html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0"><meta name="theme-color" content="#f4f7fb"><title>SAM | Security Exposure Platform</title><link rel="stylesheet" href="/assets/app.css"></head><body><div id="root"></div><script type="module" src="/assets/app.js"></script></body></html>
HTML
fi

"$ALEMBIC" -c "$ROOT/alembic.ini" upgrade head
cd "$ROOT"
"$PYTHON" -c 'import os; from sqlalchemy import select; from backend.core.database import SessionLocal; from backend.core.security import hash_password; from backend.db.models import User; session = SessionLocal(); user = session.scalar(select(User).where(User.email == os.environ["SAM_ADMIN_EMAIL"].lower())); user and setattr(user, "password_hash", hash_password(os.environ["SAM_ADMIN_PASSWORD"])); user and session.commit(); session.close()'
"$UVICORN" backend.app:app --host 127.0.0.1 --port 8000 \
  >"$LOCAL_DIR/api.log" 2>&1 &
API_PID=$!
if [[ "$USE_VITE" == true ]]; then
  (
    cd "$ROOT/frontend"
    "$VITE" --host 127.0.0.1 --strictPort
  ) >"$LOCAL_DIR/frontend.log" 2>&1 &
  VITE_PID=$!
else
  echo "Node.js unavailable; serving the existing production frontend build from FastAPI." >"$LOCAL_DIR/frontend.log"
fi

cleanup() {
  for pid in "$VITE_PID" "$API_PID"; do
    if [[ -n "$pid" ]]; then
      kill "$pid" 2>/dev/null || true
    fi
  done
  [[ -n "$VITE_PID" ]] && wait "$VITE_PID" 2>/dev/null || true
  [[ -n "$API_PID" ]] && wait "$API_PID" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

ready=false
for _ in $(seq 1 40); do
  if ! kill -0 "$API_PID" 2>/dev/null || { [[ -n "$VITE_PID" ]] && ! kill -0 "$VITE_PID" 2>/dev/null; }; then
    break
  fi
  if curl --silent --fail http://127.0.0.1:8000/health/ready >/dev/null \
    && curl --silent --fail "http://127.0.0.1:$([[ "$USE_VITE" == true ]] && echo 5173 || echo 8000)/" >/dev/null; then
    ready=true
    break
  fi
  sleep 1
done

if [[ "$ready" != true ]]; then
  echo "Local QA did not become ready. Recent service logs:" >&2
  tail -n 40 "$LOCAL_DIR/api.log" "$LOCAL_DIR/frontend.log" >&2 || true
  exit 1
fi

if [[ "$USE_VITE" == true ]]; then
  echo "SAM local QA is ready at http://127.0.0.1:5173"
else
  echo "SAM local QA is ready at http://127.0.0.1:8000 (built frontend served by FastAPI)"
fi
echo "API readiness: http://127.0.0.1:8000/health/ready"
echo "Demo login: $SAM_ADMIN_EMAIL / $SAM_ADMIN_PASSWORD"
echo "Press Ctrl+C to stop both services. This profile uses a local SQLite DB and inline QA tasks."
tail -n 0 -F "$LOCAL_DIR/api.log" "$LOCAL_DIR/frontend.log" &
TAIL_PID=$!
wait "$TAIL_PID"
