# PRAMANA Offline & Two-Laptop Deployment Guide

This guide documents how to run PRAMANA **100% offline** with zero internet connectivity for forensic demonstrations and finale presentations, on either a single laptop or across two laptops on a local LAN / hotspot.

---

## 1. External Dependency Audit

| Component / Dependency | Current Usage | Classification | Offline Strategy |
|---|---|---|---|
| Cloud hosting (Render / Vercel) | Hosted backend & frontend | Replaceable with local alternative | Run FastAPI (`uvicorn`) and Vite locally via `./start-offline.sh` or `docker-compose.offline.yml` |
| Cloud PostgreSQL | Persistent case/run/link DB | Replaceable with local alternative | Local PostgreSQL 16 (via Homebrew `initdb`/`pg_ctl` or `postgres:16-alpine` Docker image), or `--sqlite` fallback |
| Python PyPI packages (`requirements.txt`) | FastAPI, SQLAlchemy, ReportLab, Scapy, etc. | Essential (at install time) | Pre-install into `.venv` or cache wheels offline (`pip download -r requirements.txt -d ./offline-wheels`) |
| npm packages (`frontend/package.json`) | React, Vite, Tailwind, `@fontsource-variable/plus-jakarta-sans` | Essential (at build time) | Pre-install `frontend/node_modules` via `cd frontend && npm ci` before disconnecting; fonts are bundled locally via `@fontsource-variable/plus-jakarta-sans` (no Google Fonts CDN needed) |
| Gmail / Microsoft Graph OAuth Connectors | Live cloud mailbox fetch | Not required during offline execution | Upload exported `.mbox`, `.pst`, `.eml`, `.pcap`, `.csv`, `.json` files directly through the Evidence Vault |
| Ollama local LLM (`OLLAMA_HOST`) | Optional post-Jan-8 AI helper | Not required during offline execution | Deterministic pipeline (45-parameter correlation, T6 claims, T7 hypotheses, T8 reconstruction, PDF reports) requires no LLM |

---

## 2. One-Time Pre-Offline Preparation (While Internet Is Available)

Run once on each demo laptop before disconnecting from the internet:

```bash
# 1. Install Python dependencies (and optionally cache wheels)
python3 -m pip install -r requirements.txt

# 2. Install frontend dependencies & verify offline build
cd frontend && npm ci && npm run build && cd ..

# 3. (Optional, for Docker mode) Pre-pull and build offline images
docker compose -f docker-compose.offline.yml build
```

---

## 3. One-Command Offline Startup (Single Laptop)

```bash
# Start local PostgreSQL + migrations + FastAPI backend + Vite frontend + health checks
./start-offline.sh

# Or using SQLite (if PostgreSQL is not installed locally)
./start-offline.sh --sqlite

# Or using Docker Compose
./start-offline.sh --docker

# Stop all offline services cleanly
./start-offline.sh --stop
```

**Local URLs:**
- Frontend UI: `http://127.0.0.1:5173`
- Backend API: `http://127.0.0.1:8000`
- Health Check: `http://127.0.0.1:8000/health`
- 45-Parameter Registry API: `http://127.0.0.1:8000/correlation/parameters`
- OpenAPI Docs: `http://127.0.0.1:8000/docs`

---

## 4. Two-Laptop Offline Deployment (LAN / Local Hotspot)

Connect both laptops to the same local Wi-Fi router, Ethernet switch, or offline mobile hotspot (no internet required).

### Laptop 1 — Forensic Server (Database + Backend + Evidence Storage)
- **Responsibilities:** Runs local PostgreSQL (port `5433`), executes database migrations, serves FastAPI backend on `0.0.0.0:8000`, stores uploaded evidence in `.offline-data/uploads/`, runs the 45-parameter correlation engine, T7/T8 engines, and PDF report generator.
- **Startup command:**
  ```bash
  ./start-offline.sh --backend-only
  ```
- Note the printed **LAN Backend** URL, e.g. `http://192.168.1.42:8000`.
- Verify from Laptop 1:
  ```bash
  curl http://127.0.0.1:8000/health
  curl http://127.0.0.1:8000/correlation/parameters | head -c 200
  ```

### Laptop 2 — Investigator Workstation (Frontend UI)
- **Responsibilities:** Serves the React/Vite UI pointed at Laptop 1's LAN Backend URL, uploads evidence files over the LAN, runs analysis, inspects Correlation Links / Hypotheses / Timeline, and downloads immutable PDF reports.
- **Startup command:**
  ```bash
  ./start-offline.sh --frontend-only --api-url http://192.168.1.42:8000
  ```
- Open `http://127.0.0.1:5173` on Laptop 2.

### Evidence Transfer & Shutdown
- **Evidence Transfer:** Upload evidence files directly from Laptop 2's browser to Laptop 1 (`POST /cases/{case_id}/evidence`), or copy a read-only USB drive of evidence artifacts onto Laptop 2 before uploading. Every uploaded file is SHA-256 hashed on intake and persisted on Laptop 1 under `.offline-data/uploads/`.
- **Shutdown:** Run `./start-offline.sh --stop` on Laptop 2, then `./start-offline.sh --stop` on Laptop 1 (ensuring PostgreSQL flushes cleanly).
