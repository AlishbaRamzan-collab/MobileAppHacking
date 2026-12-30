# Implementation Plan — APK Vulnerability Scanner & Remediation Advisor

> **Scope note**: Built for an academic mobile security course. Static analysis only, strictly for owned or deliberately vulnerable practice APKs (e.g., DIVA, InsecureBankv2, Injured Android, OWASP UnCrackable).

---

## 1. Folder Structure

```text
appTester/
├── AGENTS.md                         # Mandatory agent & contributor security/ethics rules
├── ETHICS.md                         # One-page authorized-use & legal scope policy
├── DEMO.md                           # 5-minute teacher presentation & demo script
├── README.md                         # Setup, Docker & no-Docker dev run, and test commands
├── implementation_plan.md            # This architecture & verification plan
├── docker-compose.yml                # Orchestrates mobsf, backend, and frontend
├── .env.example                      # Environment variable template (no real secrets)
├── sample_reports/
│   ├── sample_practice_apk_report.md # Sample Markdown report generated from a practice APK
│   └── sample_practice_apk_report.pdf# Sample PDF report generated from a practice APK
├── backend/
│   ├── Dockerfile
│   ├── requirements.txt
│   ├── pyproject.toml
│   ├── app/
│   │   ├── __init__.py
│   │   ├── main.py                   # FastAPI application, CORS, lifespan & worker startup
│   │   ├── config.py                 # Environment configuration via pydantic-settings
│   │   ├── database.py               # SQLAlchemy engine & session (SQLite dev / PostgreSQL prod)
│   │   ├── models.py                 # ORM models: Scan, Finding, GeneratedReport, AuditLog
│   │   ├── schemas.py                # Pydantic request/response DTOs
│   │   ├── security.py               # APK validation, quarantine, path traversal & zip-bomb guards
│   │   ├── queue.py                  # DB-backed background job worker (no Redis required)
│   │   ├── routers/
│   │   │   ├── health.py             # GET /api/health
│   │   │   ├── scans.py              # Upload, trigger scan, status, findings, list, delete
│   │   │   ├── remediation.py        # Optional feature-flagged LLM remediation endpoint
│   │   │   ├── reports.py            # Generate & download Markdown/PDF reports
│   │   │   └── audit.py              # Read-only authorization audit log endpoint
│   │   └── services/
│   │       ├── mobsf_client.py       # Primary MobSF REST API client (/api/v1/upload, /scan, /report_json)
│   │       ├── fallback_analyzer.py  # Pure-Python static AXML/manifest/DEX/secret fallback (+ optional apktool/jadx/androguard)
│   │       ├── remediation.py        # Rule-based remediation catalog + CWE/MASVS/severity mapping + optional LLM helper
│   │       └── report_generator.py   # Markdown & ReportLab PDF generator
│   └── tests/
│       ├── conftest.py               # Isolated test DB + synthetic practice APK builder
│       ├── test_auth_gate.py         # Authorization checkbox enforcement & audit log tests
│       ├── test_severity_mapping.py  # CVSS/severity normalization, CWE/MASVS, remediation mapping
│       ├── test_scan_orchestration.py# Upload security, MobSF primary + fallback orchestration
│       └── test_e2e_practice_apk.py  # Full end-to-end upload -> scan -> findings -> MD/PDF report test
└── frontend/
    ├── Dockerfile
    ├── package.json
    ├── tsconfig.json
    ├── vite.config.ts
    ├── index.html
    └── src/
        ├── App.tsx
        ├── main.tsx
        ├── api/client.ts             # Typed API client
        ├── types/index.ts            # Shared TypeScript interfaces
        ├── components/
        │   ├── Layout.tsx
        │   ├── SeverityBadge.tsx
        │   └── ConsentGate.tsx
        └── pages/
            ├── UploadPage.tsx        # APK upload + mandatory authorization confirmation + recent scans
            ├── ScanProgressPage.tsx  # Live scan status & analyzer engine telemetry
            ├── DashboardPage.tsx     # Findings table, severity filters, CWE/MASVS tags
            ├── FindingDetailPage.tsx # Evidence, file/line, rule-based fix + optional LLM patch
            ├── ReportExportPage.tsx  # Markdown & PDF generation, inline preview & download
            └── EthicsPage.tsx        # Legal/ethics scope statement & live audit log table
```

---

## 2. Database Schema

SQLAlchemy ORM designed to run cleanly on **SQLite** (local development) and **PostgreSQL** (production) without schema changes.

```sql
CREATE TABLE scans (
    id                 VARCHAR(36) PRIMARY KEY,
    original_filename  VARCHAR(255) NOT NULL,
    sanitized_filename VARCHAR(255) NOT NULL,
    quarantine_path    VARCHAR(512) NOT NULL,
    file_size_bytes    INTEGER NOT NULL,
    sha256_hash        VARCHAR(64) NOT NULL,
    package_name       VARCHAR(255),
    version_name       VARCHAR(64),
    status             VARCHAR(32) NOT NULL DEFAULT 'uploaded', -- uploaded | queued | analyzing | completed | failed
    analyzer_used      VARCHAR(64),                            -- mobsf | builtin_fallback
    mobsf_hash         VARCHAR(128),
    authorization_confirmed BOOLEAN NOT NULL DEFAULT FALSE,
    confirmation_text  TEXT NOT NULL,
    error_message      TEXT,
    created_at         TIMESTAMP NOT NULL,
    started_at         TIMESTAMP,
    completed_at       TIMESTAMP
);

CREATE TABLE findings (
    id                 VARCHAR(36) PRIMARY KEY,
    scan_id            VARCHAR(36) NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    category           VARCHAR(64) NOT NULL,   -- debuggable_app, allow_backup, exported_component, weak_crypto, insecure_webview, cleartext_traffic, hardcoded_secret, etc.
    title              VARCHAR(255) NOT NULL,
    severity           VARCHAR(16) NOT NULL,   -- Critical | High | Medium | Low | Info
    cvss_score         FLOAT NOT NULL,
    cwe_id             VARCHAR(32) NOT NULL,   -- e.g. CWE-489
    masvs_id           VARCHAR(64) NOT NULL,   -- e.g. MASVS-RESILIENCE-1 / MASTG-TEST-0038
    file_path          VARCHAR(512),
    line_number        INTEGER,
    evidence           TEXT NOT NULL,
    description        TEXT NOT NULL,
    remediation_summary TEXT NOT NULL,
    remediation_why    TEXT NOT NULL,
    remediation_steps  TEXT NOT NULL,          -- JSON array of actionable steps
    code_example       TEXT,
    llm_suggestion     TEXT,
    created_at         TIMESTAMP NOT NULL
);

CREATE TABLE generated_reports (
    id                 VARCHAR(36) PRIMARY KEY,
    scan_id            VARCHAR(36) NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    format             VARCHAR(16) NOT NULL,   -- markdown | pdf
    file_path          VARCHAR(512) NOT NULL,
    file_size_bytes    INTEGER NOT NULL,
    created_at         TIMESTAMP NOT NULL
);

CREATE TABLE audit_logs (
    id                 VARCHAR(36) PRIMARY KEY,
    scan_id            VARCHAR(36),
    action             VARCHAR(64) NOT NULL,   -- upload_rejected | upload_accepted | scan_started | scan_completed | scan_failed | report_exported
    filename           VARCHAR(255) NOT NULL,
    sha256_hash        VARCHAR(64) NOT NULL,
    user_confirmed     BOOLEAN NOT NULL,
    confirmation_statement TEXT,
    details            TEXT,
    created_at         TIMESTAMP NOT NULL
);
```

---

## 3. API Endpoint List

| Method | Path | Purpose | Auth Gate |
|---|---|---|---|
| `GET` | `/api/health` | Service health, DB check, MobSF reachability, LLM flag status | None |
| `POST` | `/api/scans/upload` | Multipart APK upload + `authorization_confirmed=true` validation; hashes & quarantines APK | **Required (HTTP 400 if false)** |
| `POST` | `/api/scans/{scan_id}/start` | Enqueues scan into DB-backed job queue (`queued`) | **Re-verifies DB confirmation flag** |
| `GET` | `/api/scans` | List recent scans ordered by `created_at DESC` | None |
| `GET` | `/api/scans/{scan_id}` | Get scan metadata, progress status, severity summary counts | None |
| `GET` | `/api/scans/{scan_id}/findings` | List findings for a scan (optional `?severity=` filter) | None |
| `GET` | `/api/findings/{finding_id}` | Get single finding detail with evidence & full remediation | None |
| `POST` | `/api/findings/{finding_id}/llm-remediate` | Optional feature-flagged LLM patch advisor (`ENABLE_LLM_REMEDIATION=true`) | Requires feature flag |
| `POST` | `/api/scans/{scan_id}/reports` | Generate `markdown` or `pdf` report and persist metadata | None |
| `GET` | `/api/scans/{scan_id}/reports` | List generated reports for a scan | None |
| `GET` | `/api/scans/{scan_id}/reports/{report_id}/download` | Download generated report safely (path-verified) | None |
| `GET` | `/api/audit` | List authorization & scan audit log entries | None |

---

## 4. Analysis Flow Diagram

```mermaid
flowchart TD
    U[User Selects Practice APK & Checks Authorization Box] --> API[POST /api/scans/upload]
    API --> G{Authorization Confirmed?}
    G -- No --> R[Reject HTTP 400 + Log upload_rejected in audit_logs]
    G -- Yes --> V[Validate .apk ext, ZIP magic bytes, size limit, AndroidManifest.xml, sanitize filename]
    V -- Invalid --> R2[Reject HTTP 400 + Remove temp file]
    V -- Valid --> Q[Save to Quarantine + Compute SHA-256 + Create Scan & AuditLog]
    Q --> S[POST /api/scans/:id/start -> status = queued]
    S --> W[DB Job Worker Picks Up Queued Scan]
    W --> M{MobSF Available?}
    M -- Yes --> M1[POST /api/v1/upload -> hash]
    M1 --> M2[POST /api/v1/scan -> static JSON]
    M2 --> N[Normalize Findings + Attach Rule-Based Remediation + CWE/MASVS/CVSS]
    M -- Unavailable / Error --> F[Built-in Static Fallback: Pure-Python AXML Manifest Parser + Optional apktool/jadx/androguard + DEX/Resource Secret & API Scanner]
    F --> N
    N --> DB[(Persist Findings + Update Scan = completed + AuditLog)]
    DB --> UI[Findings Dashboard & Detail View]
    UI --> EXP[POST /api/scans/:id/reports -> Markdown / PDF Export]
```

---

## 5. Test Plan

1. **Authorization Gate (`backend/tests/test_auth_gate.py`)**
   - Reject upload when `authorization_confirmed` is `false` or omitted (HTTP 400/422) and verify `upload_rejected` audit entry is written.
   - Verify starting a scan without persisted `authorization_confirmed=True` is rejected with HTTP 403/400.
   - Verify accepted upload writes `upload_accepted` with filename, SHA-256, timestamp, and confirmation boolean.
2. **Severity, CWE, MASVS & Remediation Mapping (`backend/tests/test_severity_mapping.py`)**
   - Verify every supported finding category (`debuggable_app`, `allow_backup`, `cleartext_traffic`, `exported_component`, `weak_crypto`, `insecure_webview`, `hardcoded_secret`, etc.) maps to valid severity, CVSS range (`0.0–10.0`), `CWE-*`, `MASVS-*`/`MASTG-*`, and non-empty rule-based remediation (`summary`, `why`, `steps`, `code_example`).
   - Verify MobSF severity normalization (`high` -> `High`, `warning` -> `Medium`, `info` -> `Info`, etc.).
3. **Scan Orchestration & File Security (`backend/tests/test_scan_orchestration.py`)**
   - Verify path traversal filenames (`../../evil.apk`), non-ZIP files, ZIPs missing `AndroidManifest.xml`, and oversized payloads are rejected before quarantine.
   - Verify MobSF primary path works when MobSF HTTP responses are mocked (`/api/v1/upload`, `/api/v1/scan`, `/api/v1/report_json`).
   - Verify automatic fallback to `builtin_fallback` when MobSF is unreachable or unconfigured.
4. **End-to-End Practice APK Scan (`backend/tests/test_e2e_practice_apk.py`)**
   - Build a realistic practice APK fixture (valid ZIP with binary AXML `AndroidManifest.xml` containing `android:debuggable="true"`, `android:allowBackup="true"`, `android:usesCleartextTraffic="true"`, exported activity without permission, plus `classes.dex` containing weak `DES` cipher usage, `setJavaScriptEnabled(true)` WebView, and a synthetic hardcoded test token).
   - Upload via `POST /api/scans/upload` with `authorization_confirmed=true`, trigger `POST /api/scans/{id}/start`, wait for worker completion, assert expected findings appear with location/evidence/remediation, and export both Markdown and PDF reports verifying valid non-empty files.
5. **Frontend Typecheck & Build (`npm run build`)**
   - Verify TypeScript compilation (`tsc --noEmit`) and Vite production bundle build cleanly.

---

## 6. Five-Minute Demo Script Summary

See [`DEMO.md`](./DEMO.md) for the exact step-by-step presenter script:
1. **0:00–0:45**: Introduce problem, legal scope (`Ethics & Scope` page), and architecture (FastAPI + MobSF/Fallback + React + SQLite/Postgres).
2. **0:45–1:30**: Demonstrate authorization guardrail (attempting upload without checkbox fails cleanly and logs rejection).
3. **1:30–2:30**: Check confirmation box, upload practice APK (DIVA / Injured Android / included sample practice APK), watch live scan progress.
4. **2:30–4:00**: Walk through Findings Dashboard, filter by High/Medium severity, inspect a finding detail (file path, line number, evidence, CWE, OWASP MASVS/MASTG, concrete Kotlin/XML fix).
5. **4:00–5:00**: Export Markdown and PDF reports, open `audit_logs` on the Ethics page to show full accountability trail.
