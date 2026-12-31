#!/usr/bin/env bash
# PRAMANA — One-Command Offline Startup Script
#
# Starts the complete PRAMANA forensic platform locally with zero internet access:
#   - Database (local PostgreSQL via initdb/pg_ctl, or SQLite with --sqlite)
#   - Database migrations (app.db.migrate)
#   - FastAPI backend (45-parameter correlation engine, T7/T8, immutable runs, PDF reports)
#   - React/Vite frontend (when node/npm is available and not --backend-only)
#
# Usage:
#   ./start-offline.sh                                  # Full local stack (PostgreSQL + Backend + Frontend)
#   ./start-offline.sh --sqlite                         # Full local stack using SQLite (no Postgres required)
#   ./start-offline.sh --backend-only                   # Laptop 1 (two-laptop mode): DB + Backend on 0.0.0.0:8000
#   ./start-offline.sh --frontend-only --api-url URL    # Laptop 2 (two-laptop mode): Frontend pointed at Laptop 1
#   ./start-offline.sh --docker                         # Docker Compose offline stack (docker-compose.offline.yml)
#   ./start-offline.sh --stop                           # Stop background offline services cleanly

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DATA_DIR="${PRAMANA_OFFLINE_DIR:-$ROOT_DIR/.offline-data}"
PG_DATA="$DATA_DIR/pgdata"
UPLOAD_DIR="${UPLOAD_DIR:-$DATA_DIR/uploads}"
PID_DIR="$DATA_DIR/pids"
LOG_DIR="$DATA_DIR/logs"

BACKEND_HOST="${BACKEND_HOST:-0.0.0.0}"
BACKEND_PORT="${BACKEND_PORT:-8000}"
FRONTEND_HOST="${FRONTEND_HOST:-0.0.0.0}"
FRONTEND_PORT="${FRONTEND_PORT:-5173}"
PG_PORT="${PG_PORT:-5433}"
PG_DB="${POSTGRES_DB:-pramana_offline}"
PG_USER="${POSTGRES_USER:-postgres}"

MODE="local"
USE_SQLITE=0
RUN_BACKEND=1
RUN_FRONTEND=1
API_URL=""
STOP_ONLY=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --docker) MODE="docker"; shift ;;
    --local) MODE="local"; shift ;;
    --sqlite) USE_SQLITE=1; shift ;;
    --backend-only) RUN_BACKEND=1; RUN_FRONTEND=0; shift ;;
    --frontend-only) RUN_BACKEND=0; RUN_FRONTEND=1; shift ;;
    --api-url) API_URL="${2:?--api-url requires a URL}"; shift 2 ;;
    --stop) STOP_ONLY=1; shift ;;
    -h|--help)
      sed -n '2,18p' "$0"
      exit 0
      ;;
    *)
      echo "[ERROR] Unknown option: $1" >&2
      exit 2
      ;;
  esac
done

detect_lan_ip() {
  if command -v ipconfig >/dev/null 2>&1; then
    ipconfig getifaddr en0 2>/dev/null || ipconfig getifaddr en1 2>/dev/null || echo "127.0.0.1"
  elif command -v hostname >/dev/null 2>&1; then
    hostname -I 2>/dev/null | awk '{print $1}' || echo "127.0.0.1"
  else
    echo "127.0.0.1"
  fi
}

stop_services() {
  echo "[PRAMANA] Stopping offline services..."
  for svc in frontend backend; do
    if [[ -f "$PID_DIR/${svc}.pid" ]]; then
      pid="$(cat "$PID_DIR/${svc}.pid")"
      if kill -0 "$pid" 2>/dev/null; then
        # Terminate child processes (e.g. vite spawned under npm) before parent
        pkill -P "$pid" 2>/dev/null || true
        kill "$pid" 2>/dev/null || true
        echo "  - Stopped $svc (PID $pid)"
      fi
      rm -f "$PID_DIR/${svc}.pid"
    fi
  done
  if [[ -d "$PG_DATA" ]] && command -v pg_ctl >/dev/null 2>&1; then
    pg_ctl -D "$PG_DATA" -m fast stop >/dev/null 2>&1 || true
    echo "  - Stopped local PostgreSQL"
  fi
  if [[ "$MODE" == "docker" ]] && command -v docker >/dev/null 2>&1; then
    docker compose -f "$ROOT_DIR/docker-compose.offline.yml" down >/dev/null 2>&1 || true
  fi
  echo "[PRAMANA] Offline services stopped."
}

if [[ "$STOP_ONLY" -eq 1 ]]; then
  stop_services
  exit 0
fi

mkdir -p "$DATA_DIR" "$UPLOAD_DIR" "$PID_DIR" "$LOG_DIR"

if [[ "$MODE" == "docker" ]]; then
  command -v docker >/dev/null 2>&1 || { echo "[ERROR] docker is required for --docker mode." >&2; exit 1; }
  echo "[PRAMANA] Starting offline Docker Compose stack..."
  if [[ ! -f "$ROOT_DIR/.env" ]]; then
    cp "$ROOT_DIR/.env.example" "$ROOT_DIR/.env"
    echo "[PRAMANA] Created .env from .env.example"
  fi
  docker compose -f "$ROOT_DIR/docker-compose.offline.yml" up -d --build
  echo "[PRAMANA] Waiting for backend health check..."
  for _ in $(seq 1 30); do
    if curl -sf "http://127.0.0.1:${BACKEND_PORT}/health" >/dev/null 2>&1; then
      break
    fi
    sleep 1
  done
  curl -sf "http://127.0.0.1:${BACKEND_PORT}/health" >/dev/null
  echo "[PRAMANA] Docker offline stack is UP:"
  echo "  Backend : http://127.0.0.1:${BACKEND_PORT} (health: OK)"
  echo "  Frontend: http://127.0.0.1:${FRONTEND_PORT}"
  exit 0
fi

# --- Local Offline Mode ---
PYTHON_BIN="${PYTHON_BIN:-python3}"
if [[ "$RUN_BACKEND" -eq 1 ]]; then
  command -v "$PYTHON_BIN" >/dev/null 2>&1 || { echo "[ERROR] python3 is required." >&2; exit 1; }
  "$PYTHON_BIN" -c "import fastapi, sqlalchemy, uvicorn, reportlab" 2>/dev/null || {
    echo "[ERROR] Missing Python dependencies. Install offline wheels or run: pip install -r requirements.txt" >&2
    exit 1
  }
fi

if [[ "$RUN_BACKEND" -eq 1 ]]; then
  if [[ "$USE_SQLITE" -eq 0 ]] && command -v initdb >/dev/null 2>&1 && command -v pg_ctl >/dev/null 2>&1 && command -v psql >/dev/null 2>&1; then
    echo "[1/5] Starting local offline PostgreSQL on port ${PG_PORT}..."
    if [[ ! -f "$PG_DATA/PG_VERSION" ]]; then
      initdb -D "$PG_DATA" -U "$PG_USER" --auth=trust --encoding=UTF8 --no-locale >"$LOG_DIR/pg_init.log" 2>&1
    fi
    if ! pg_ctl -D "$PG_DATA" status >/dev/null 2>&1; then
      pg_ctl -D "$PG_DATA" -o "-p ${PG_PORT} -k ${DATA_DIR}" -l "$LOG_DIR/postgres.log" start >/dev/null
    fi
    if ! psql -h 127.0.0.1 -p "$PG_PORT" -U "$PG_USER" -lqt | cut -d \| -f 1 | grep -qw "$PG_DB"; then
      psql -h 127.0.0.1 -p "$PG_PORT" -U "$PG_USER" -c "CREATE DATABASE ${PG_DB};" >/dev/null
    fi
    export DATABASE_URL="postgresql+psycopg2://${PG_USER}@127.0.0.1:${PG_PORT}/${PG_DB}"
  else
    echo "[1/5] Using local offline SQLite database ($DATA_DIR/pramana_offline.db)..."
    export DATABASE_URL="sqlite:///$DATA_DIR/pramana_offline.db"
  fi

  export UPLOAD_DIR
  export PYTHONPATH="$ROOT_DIR/backend:$ROOT_DIR/evidence-engine:$ROOT_DIR/intelligence:$ROOT_DIR"

  echo "[2/5] Running database migrations..."
  "$PYTHON_BIN" -c "from app.db.session import engine; from app.db.migrate import migrate; migrate(engine)"

  echo "[3/5] Starting FastAPI backend on ${BACKEND_HOST}:${BACKEND_PORT}..."
  if [[ -f "$PID_DIR/backend.pid" ]] && kill -0 "$(cat "$PID_DIR/backend.pid")" 2>/dev/null; then
    kill "$(cat "$PID_DIR/backend.pid")" 2>/dev/null || true
    sleep 1
  fi
  (
    cd "$ROOT_DIR/backend"
    nohup "$PYTHON_BIN" -m uvicorn app.main:app --host "$BACKEND_HOST" --port "$BACKEND_PORT" \
      >"$LOG_DIR/backend.log" 2>&1 &
    echo $! >"$PID_DIR/backend.pid"
  )

  echo "[4/5] Performing backend health & 45-parameter registry checks..."
  HEALTH_OK=0
  for _ in $(seq 1 30); do
    if curl -sf "http://127.0.0.1:${BACKEND_PORT}/health" >/dev/null 2>&1; then
      HEALTH_OK=1
      break
    fi
    sleep 0.5
  done
  if [[ "$HEALTH_OK" -ne 1 ]]; then
    echo "[ERROR] Backend failed to become healthy. Check $LOG_DIR/backend.log" >&2
    exit 1
  fi
  PARAM_COUNT="$("$PYTHON_BIN" -c "import json, urllib.request; d=json.loads(urllib.request.urlopen('http://127.0.0.1:${BACKEND_PORT}/correlation/parameters').read()); print(d['counts']['total_registered'])")"
  echo "  - /health: OK"
  echo "  - /correlation/parameters: OK (${PARAM_COUNT} parameters loaded)"
fi

if [[ "$RUN_FRONTEND" -eq 1 ]]; then
  if [[ "$RUN_BACKEND" -eq 0 && -n "$API_URL" ]]; then
    echo "[4/5] Checking Laptop 1 backend reachability at ${API_URL}/health..."
    if curl -sf "${API_URL}/health" >/dev/null 2>&1; then
      echo "  - Remote backend ${API_URL}/health: OK"
    else
      echo "  - [WARN] Could not reach ${API_URL}/health yet; start Laptop 1 (--backend-only) and verify LAN/firewall." >&2
    fi
  fi
  if command -v npm >/dev/null 2>&1 && [[ -d "$ROOT_DIR/frontend/node_modules" ]]; then
    TARGET_API_URL="${API_URL:-http://127.0.0.1:${BACKEND_PORT}}"
    echo "[5/5] Starting offline frontend on ${FRONTEND_HOST}:${FRONTEND_PORT} (VITE_API_URL=${TARGET_API_URL})..."
    if [[ -f "$PID_DIR/frontend.pid" ]] && kill -0 "$(cat "$PID_DIR/frontend.pid")" 2>/dev/null; then
      pkill -P "$(cat "$PID_DIR/frontend.pid")" 2>/dev/null || true
      kill "$(cat "$PID_DIR/frontend.pid")" 2>/dev/null || true
      sleep 1
    fi
    (
      cd "$ROOT_DIR/frontend"
      VITE_API_URL="$TARGET_API_URL" nohup npm run dev -- --host "$FRONTEND_HOST" --port "$FRONTEND_PORT" \
        >"$LOG_DIR/frontend.log" 2>&1 &
      echo $! >"$PID_DIR/frontend.pid"
    )
    UI_OK=0
    for _ in $(seq 1 30); do
      if curl -sf "http://127.0.0.1:${FRONTEND_PORT}/" >/dev/null 2>&1; then
        UI_OK=1
        break
      fi
      sleep 0.5
    done
    if [[ "$UI_OK" -ne 1 ]]; then
      echo "[ERROR] Frontend failed to become healthy on port ${FRONTEND_PORT}. Check $LOG_DIR/frontend.log" >&2
      tail -n 20 "$LOG_DIR/frontend.log" >&2 || true
      exit 1
    fi
    echo "  - Frontend http://127.0.0.1:${FRONTEND_PORT}/: OK"
  else
    echo "[5/5] Frontend skipped (install frontend/node_modules with 'cd frontend && npm ci' before going offline)."
  fi
fi

LAN_IP="$(detect_lan_ip)"
echo ""
echo "============================================================"
echo " PRAMANA OFFLINE ENVIRONMENT READY"
echo "============================================================"
if [[ "$RUN_BACKEND" -eq 1 ]]; then
  echo " Database   : ${DATABASE_URL}"
  echo " Backend    : http://127.0.0.1:${BACKEND_PORT}"
  echo " LAN Backend: http://${LAN_IP}:${BACKEND_PORT}  (use for Laptop 2)"
  echo " API Docs   : http://127.0.0.1:${BACKEND_PORT}/docs"
  echo " Parameters : http://127.0.0.1:${BACKEND_PORT}/correlation/parameters"
fi
if [[ "$RUN_FRONTEND" -eq 1 ]] && [[ -f "$PID_DIR/frontend.pid" ]]; then
  echo " Frontend   : http://127.0.0.1:${FRONTEND_PORT}"
  echo " LAN UI     : http://${LAN_IP}:${FRONTEND_PORT}"
fi
echo " Logs       : ${LOG_DIR}"
echo " Stop       : ./start-offline.sh --stop"
echo "============================================================"
