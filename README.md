# APK Vulnerability Scanner & Remediation Advisor

An academic, static-analysis web application that accepts an uploaded Android `.apk` (strictly owned or deliberately vulnerable practice targets), analyzes it using **MobSF** (primary) or a **built-in pure-Python static fallback analyzer**, maps findings to **CVSS, CWE, and OWASP MASVS/MASTG**, attaches **actionable remediation advice**, and exports **Markdown** and **PDF** reports.

> **Legal & Ethical Notice:** See [`ETHICS.md`](./ETHICS.md) and [`AGENTS.md`](./AGENTS.md). Unauthorized testing of third-party production APKs is prohibited. This tool never executes uploaded APKs and rejects scans without explicit authorization confirmation.

---

## Features

- **Mandatory Pre-Scan Authorization Gate:** Backend rejects uploads and scan triggers (`HTTP 400 / 403`) unless the user explicitly confirms ownership or written authorization for a practice target. All actions are recorded in `audit_logs`.
- **Dual Static Analysis Engine:**
  - **Primary:** MobSF REST API (`/api/v1/upload` → `/api/v1/scan` → `/api/v1/report_json`).
  - **Fallback:** Built-in pure-Python static analyzer (binary AXML `AndroidManifest.xml` decoder + DEX/resource string-pattern scanner for secrets, weak crypto, cleartext URLs, insecure WebViews, exported components, debuggable/backup flags). The current fallback does not invoke `apktool`, `jadx`, or `androguard`.
- **Actionable Fix Advisor:** Every category includes *What the problem is*, *Why it matters*, *Concrete fix steps*, and *Code/config examples*, plus an optional feature-flagged LLM patch endpoint (`ENABLE_LLM_REMEDIATION=false` by default).
- **Safe File Handling:** `.apk` extension check, ZIP magic-byte verification, `AndroidManifest.xml` check, zip-bomb size/entry bounds, filename sanitization, path-traversal prevention, and read-only quarantine storage.
- **Report Export:** One-click Markdown (`.md`) and ReportLab PDF (`.pdf`) report generation.
- **No-APK Scanning:** Submit Android source/config files or use the synthetic built-in practice APK demo.

## How the Project Works

### Architecture

```text
React + TypeScript web UI
          | HTTP / JSON and multipart upload
          v
FastAPI backend --- SQLAlchemy --- SQLite by default
          |                         (PostgreSQL URL also supported)
          +-- Quarantine and database-backed scan worker
          +-- MobSF static-analysis API (primary when configured/reachable)
          +-- Built-in Python static analyzer (fallback)
                         |
                         v
                Normalized findings
                + remediation catalog
                + Markdown/PDF reports
```

The browser application is the scanner interface. The separate Android Studio `app/` module is currently a Jetpack Compose starter screen; it does not upload APKs or run scans.

### APK Upload and Scan Lifecycle

1. The user selects an APK and checks the authorization box. The frontend submits the confirmation boolean and exact required statement with the file.
2. The backend rejects an unchecked or mismatched confirmation. It streams the upload to quarantine in bounded chunks, hashes it, and validates the APK extension, ZIP structure and magic bytes, manifest presence/size, archive paths, entry count, and configured size bounds.
3. The backend creates a `scans` record and audit event after validation. Invalid/oversized uploads are rejected and logged without buffering the whole request in application memory.
4. The frontend calls `POST /api/scans/{scan_id}/start`. The scan becomes `queued`; a background worker started with FastAPI picks it up and marks it `analyzing`.
5. The worker updates the scan's persisted progress stage. While the MobSF upload request is active, the UI explicitly displays **Uploading APK to MobSF** with an indeterminate progress bar; it does not imply byte-level percentage. Once MobSF accepts the file, the UI reports that static analysis is running. If MobSF is unavailable or errors, the worker reports the fallback and runs the built-in analyzer. A successful MobSF response with no normalized findings also triggers fallback analysis.
6. Findings, analyzer name, package/version metadata, completion status, progress message, and an audit event are saved. The UI polls scan status and then loads findings from the API.

Source-only scans and the built-in demo create queued scans directly, so they do not need the separate APK `/start` request.

### What the Analyzers Check

MobSF is the primary analyzer when available. The backend normalizes supported MobSF manifest, code-analysis, and secret results into the application's finding format.

The built-in analyzer reads the APK as a ZIP archive; it never installs or executes it. It decodes binary Android manifests and checks selected settings such as `android:debuggable`, `android:allowBackup`, `android:usesCleartextTraffic`, and exported components without a permission. It also scans selected text/resource files and printable strings in DEX files for patterns including candidate hardcoded secrets, `http://` endpoints, weak crypto/hash references, WebView APIs, `java.util.Random`, raw SQLite calls, and debug logging. Source-only scans apply related checks to submitted manifest, Gradle, Kotlin/Java, and configuration text.

**Interpret findings as static-analysis leads, not proof of exploitability or proof that an app is secure.** The built-in DEX checks are string/pattern based, not full bytecode decompilation or semantic analysis. They can miss issues or flag patterns that are harmless in context. DEX findings generally do not have source line numbers.

### Findings, Remediation, and Reports

The backend maps recognized categories to normalized severity/CVSS, CWE, OWASP MASVS/MASTG references, evidence, and a deterministic remediation template. Templates explain the issue, its impact, fix steps, and a code/configuration example. The advice is not applied automatically: developers must make and verify changes in their source project.

Optional LLM remediation is disabled by default. If enabled and configured, a user-provided snippet is sent to the configured OpenAI-compatible API endpoint. Do not enable it for code that you are not permitted to disclose to that service.

Reports can be generated after a scan completes. Markdown and PDF include scan metadata, severity totals, findings, evidence, mappings, and remediation advice. Scan records, findings, report metadata, and audit events are stored in the backend database; report files and quarantined APKs are stored under their configured directories.

### Frontend State

The React frontend uses page-level React state rather than a global state-management library. It fetches persistent scan/finding/report data from the API; the progress page polls the scan endpoint while the status is `uploaded`, `queued`, or `analyzing`. Upload selections, filters, form input, and loading/error indicators are transient browser state.

### Main API Routes

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/api/health` | Database, MobSF, and optional LLM status |
| `POST` | `/api/scans/upload` | Validate, quarantine, and record an authorized APK upload |
| `POST` | `/api/scans/{scan_id}/start` | Queue an uploaded APK for analysis |
| `POST` | `/api/scans/upload-source` | Queue submitted source/config files for static checks |
| `POST` | `/api/scans/demo-practice` | Queue the generated synthetic practice APK |
| `GET` | `/api/scans/{scan_id}` | Read scan status and severity totals |
| `GET` | `/api/scans/{scan_id}/findings` | Read findings, optionally filtered by severity |
| `GET` | `/api/findings/{finding_id}` | Read finding detail and remediation |
| `POST` | `/api/findings/{finding_id}/llm-remediate` | Request optional LLM remediation |
| `POST` | `/api/scans/{scan_id}/reports` | Generate Markdown or PDF |
| `GET` | `/api/audit` | Read recent audit events |

Interactive API documentation is available at `http://localhost:8080/docs` when the backend is running.

---

## Quick Start (Docker Compose)

1. Copy `.env.example` to `.env` and set `MOBSF_API_KEY` to a private random value (required):
   ```bash
   cp .env.example .env
   ```
   In Windows PowerShell, use `Copy-Item .env.example .env`, then edit `.env`.
2. Start MobSF, FastAPI backend, and React frontend:
   ```bash
   docker compose up --build
   ```
3. Open the local-only UI at `http://127.0.0.1:5173` (Backend API at `http://127.0.0.1:8080/docs`, MobSF at `http://127.0.0.1:8000`).

Compose binds all published ports to loopback and waits for MobSF's authenticated health check before starting the backend. Do not remove the loopback bindings or expose these unauthenticated services to a network.

---

## Local Development Mode (No Docker)

### 1. Backend (Python 3.11+)
```bash
cd backend
python -m venv .venv
# Windows PowerShell: .venv\Scripts\Activate.ps1
# macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8080
```
*Without MobSF running locally, the backend automatically uses the built-in static analyzer.*

### 2. Frontend (Node.js 20+)
```bash
cd frontend
npm install
npm run dev
```
Open `http://localhost:5173` (Vite proxies `/api/*` to `http://localhost:8080`).

---

## Running Tests

### Backend Unit & End-to-End Tests
```bash
cd backend
pytest -v
```
Tests cover:
- Mandatory authorization checkbox enforcement & audit logging (`tests/test_auth_gate.py`)
- Severity/CVSS normalization, CWE/MASVS mapping, and remediation templates (`tests/test_severity_mapping.py`)
- File upload validation, MobSF primary orchestration, and fallback behavior (`tests/test_scan_orchestration.py`)
- End-to-end practice APK upload, scan, findings verification, and Markdown/PDF report export (`tests/test_e2e_practice_apk.py`)

### Frontend Typecheck & Production Build
```bash
cd frontend
npm run build
```

---

## Sample Reports

Pre-generated sample reports from a deliberately vulnerable practice APK are available in [`sample_reports/`](./sample_reports/):
- [`sample_reports/sample_practice_apk_report.md`](./sample_reports/sample_practice_apk_report.md)
- [`sample_reports/sample_practice_apk_report.pdf`](./sample_reports/sample_practice_apk_report.pdf)
