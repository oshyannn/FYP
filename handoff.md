# SafeBrowse Azure Deployment Handoff

This document covers everything needed to deploy SafeBrowse to **Azure Container Apps (Backend API)** + **Azure Container Apps Jobs (disposable Scanner)** + **Windows Electron `.exe`** + **Private Chrome Extension**.

---

## 1. Architecture Summary

- **Backend API (`Backend/Dockerfile`)**: Python 3.13 + Flask 3.1.3 served via `gunicorn` on `0.0.0.0:$PORT` (default `8000`) with `ProxyFix`, `GET /health`, and CORS enabled for `chrome-extension://*`, Electron, and `CORS_ORIGINS`.
- **Disposable Dynamic Scanner (`Scanner/Dockerfile`)**: Standalone Playwright/Chromium worker (`Scanner/worker.py`) running as non-root `pwuser` with zero host volume mounts.
  - **Local dev (`SCANNER_MODE=local`)**: Backend spawns local `docker run` containers and reads JSON from stdout.
  - **Azure cloud (`SCANNER_MODE=azure`)**: Backend triggers an on-demand **Azure Container Apps Job** (`azure-mgmt-appcontainers` + `DefaultAzureCredential`), passing per-scan environment variable overrides (`SCAN_ID`, `TARGET_URL`, `SCAN_URL`, `CALLBACK_URL`, `SCANNER_CALLBACK_TOKEN`). The worker POSTs the captured evidence/DOM back to `POST /api/internal/dynamic-scans/<job_id>/callback` (authenticated via `X-Scanner-Token`), where the Backend evaluates AI 2 and updates Supabase (`dynamic_scans` + `detection_history`).
- **Desktop App (`DesktopApp/`)**: Configurable backend URL via `VITE_API_BASE_URL` (baked into `electron/api-config.json` at build time, overridable via `SAFEBROWSE_API`) + `electron-builder` Windows NSIS `.exe` installer config (`npm run dist:win`).
- **Chrome Extension (`Extension/`)**: Configurable backend URL via `VITE_API_BASE_URL` (injected into both the React popup and `Extension/chrome/api-config.js` by `Extension/ui/build.mjs`), with `https://*.azurecontainerapps.io/*` in `host_permissions`.

---

## 2. Required Environment Variables

### A. Backend Container App
| Variable | Required | Example / Notes |
| :--- | :---: | :--- |
| `APP_ENV` | Yes | `production` |
| `PORT` | Yes | `8000` (Azure ingress target port) |
| `HTTPS` | Yes | `true` (enables HSTS header) |
| `SECRET_KEY` | Yes | 32+ char hex string (`python -c "import secrets; print(secrets.token_hex(32))"`) |
| `DATABASE_URL` | Yes | Supabase Session Pooler URI ending with `?sslmode=require` |
| `BASE_URL` | Yes | `https://<your-backend>.azurecontainerapps.io` |
| `GMAIL_USER` | Yes (prod) | Gmail address for verification/reset emails |
| `GMAIL_APP_PASSWORD` | Yes (prod) | Gmail 16-char App Password |
| `MAIL_FROM_NAME` | No | `SafeBrowse` |
| `REQUIRE_AUTH_FOR_ANALYZE` | No | `true` (recommended in production) |
| `CORS_ORIGINS` | No | Comma-separated extra web origins (Electron + `chrome-extension://*` are already allowed) |
| `PHISHTANK_API_KEY` | No | Optional PhishTank API key |
| `GOOGLE_SAFE_BROWSING_API_KEY` | No | Optional Google Safe Browsing key |
| `GUNICORN_WORKERS` | No | `1` (recommended so ~530 MB ML models load once in RAM) |
| `GUNICORN_THREADS` | No | `4` |
| `GUNICORN_TIMEOUT` | No | `120` |
| `SCANNER_MODE` | Yes | `azure` (use `local` for local Docker dev) |
| `AZURE_SUBSCRIPTION_ID` | Yes (azure) | Azure Subscription ID hosting the Container Apps Job |
| `AZURE_RESOURCE_GROUP` | Yes (azure) | Resource Group containing the Scanner Job |
| `AZURE_SCANNER_JOB_NAME` | Yes (azure) | Name of the Azure Container Apps Job (manual trigger) |
| `AZURE_SCANNER_CONTAINER_NAME` | No | `scanner` (must match the container name inside the Job template) |
| `SCANNER_CALLBACK_SECRET` | Yes (azure) | 32+ char random shared secret for `/api/internal/dynamic-scans/<id>/callback` |
| `SCANNER_CALLBACK_BASE_URL` | No | Optional override if callback base URL differs from `BASE_URL` |
| `SCAN_NAV_TIMEOUT_MS` | No | `25000` |
| `SCAN_POST_LOAD_MS` | No | `3000` |
| `SCAN_TOTAL_BUDGET_S` | No | `40` (must stay ≥10s below `DYNAMIC_SCANNER_TIMEOUT_S`) |
| `DYNAMIC_SCANNER_TIMEOUT_S` | No | `55` |

> **Azure Managed Identity**: Enable a **System-Assigned Managed Identity** on the Backend Container App and grant it a role with `Microsoft.App/jobs/read` and `Microsoft.App/jobs/start/action` (or **Contributor**) on the Scanner Container Apps Job so `DefaultAzureCredential` works without storing Azure keys.

### B. Scanner Container Apps Job (Manual Trigger)
- **No static secrets required.**
- Per-execution env overrides (`SCAN_ID`, `TARGET_URL`, `SCAN_URL`, `SCAN_NAV_TIMEOUT_MS`, `SCAN_POST_LOAD_MS`, `SCAN_TOTAL_BUDGET_S`, `CALLBACK_URL`, `SCANNER_CALLBACK_TOKEN`) are injected automatically by the Backend on every job start.
- Recommended resources: **1.0 vCPU / 2.0 GiB RAM**, `replicaTimeout: 120`, `replicaRetryLimit: 0`.

---

## 3. Exact Build Commands

### Backend Docker Image *(run from repo root `d:\SYFYP\FYP`)*
```powershell
docker build -f Backend/Dockerfile -t <acr-name>.azurecr.io/safebrowse-backend:latest .
docker push <acr-name>.azurecr.io/safebrowse-backend:latest
```

### Scanner Docker Image *(run from repo root `d:\SYFYP\FYP`)*
```powershell
docker build -f Scanner/Dockerfile -t <acr-name>.azurecr.io/safebrowse-scanner:latest Scanner
docker push <acr-name>.azurecr.io/safebrowse-scanner:latest
```

### Windows Electron `.exe` Installer (NSIS)
```powershell
cd DesktopApp
npm install
$env:VITE_API_BASE_URL="https://<your-backend>.azurecontainerapps.io"
npm run dist:win
```
Output installer is written to `DesktopApp/release/`.

### Private Chrome Extension Production Build
```powershell
cd Extension/ui
npm install
$env:VITE_API_BASE_URL="https://<your-backend>.azurecontainerapps.io"
npm run build
```
Then zip `Extension/chrome/` (or load `Extension/chrome/` as an unpacked extension in Chrome).

---

## 4. ML Model Files & Supabase Checklist

### ML Models (Gitignored!)
- Active models required at runtime:
  - `AIDev/models/model.joblib` (~470 MB, AI 1 URL lexical model)
  - `AIDev/models/model_content.joblib` (~57 MB, AI 2 page content model)
- **Important**: `.gitignore` excludes `AIDev/models/**/*.joblib`. Both files exist locally on this machine, so build the Backend Docker image from a machine that has these `.joblib` files in `AIDev/models/` (or fetch them into `AIDev/models/` in CI before `docker build`).
- Allocate at least **2.0 GiB RAM** (1.0 vCPU) to the Backend Container App so both models remain loaded in memory under `gunicorn --workers 1 --threads 4`.

### Supabase Database
- All required tables and columns (`public.users`, `public.sessions`, `public.detection_history`, `public.dynamic_scans`, `public.global_urls`, `public.saved_urls`, `public.whitelist_entries`, etc.) are already provisioned in Supabase.
- **No new Supabase tables or migrations are needed.**

### Health Probe Configuration (Azure Container Apps)
- **Liveness / Readiness Probe**: HTTP `GET /health` on port `8000` (returns `200 {"status": "ok", "auth_ready": true}`).
