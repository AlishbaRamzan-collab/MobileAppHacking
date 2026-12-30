# Presentation Package — APK Vulnerability Scanner & Remediation Advisor

**Course Context:** Academic Mobile Application Security Course  
**Repository:** `appTester` (`backend/`, `frontend/`, `sample_reports/`, `ETHICS.md`, `DEMO.md`)

---

## 1. 12-Slide Presentation Outline (with Speaker Notes)

> **Slide Order Note:** Per course and project policy, **Ethics & Authorized Testing** is placed first as Slide 1.

### Slide 1 — Ethics, Legal Scope & Authorized Testing *(Mandatory First Slide)*
- **Slide Bullets:**
  - Static analysis only for **owned**, **written-permission**, or **deliberately vulnerable practice APKs** (DIVA, InsecureBankv2, InjuredAndroid, OWASP UnCrackable).
  - Unauthorized scanning or reverse engineering of third-party production apps violates cybercrime laws (e.g., CFAA, Computer Misuse Act) in most jurisdictions.
  - Built-in technical guardrails: mandatory pre-scan confirmation checkbox, API enforcement (`HTTP 400/403`), non-executable upload quarantine, and immutable `audit_logs`.
  - Explicitly out of scope: Play Store scraping, APK execution/Frida hooking, and live verification of extracted credentials.
- **Speaker Notes:**
  > "Before discussing any technical features, we start with ethics and legal boundaries. Mobile security tooling carries dual-use risk, so our architecture enforces authorization by design. Every upload requires explicit confirmation that the APK is owned, authorized in writing, or a practice target like DIVA or InsecureBankv2. The backend rejects unconfirmed requests, logs every attempt in `audit_logs`, and never executes uploaded APKs."

### Slide 2 — Title & Problem Statement
- **Slide Bullets:**
  - **Title:** *APK Vulnerability Scanner & Remediation Advisor*
  - **Problem:** Academic and junior mobile developers often struggle to translate raw static-scanner warnings into concrete Android code fixes.
  - **Goal:** Accept an authorized `.apk`, detect static security flaws, map them to **CVSS / CWE / OWASP MASVS**, and deliver **specific XML/Kotlin/Java remediation**.
- **Speaker Notes:**
  > "Standard security scanners output long lists of cryptic warnings without telling a student *why* an issue matters or *how* to patch it in `AndroidManifest.xml` or `build.gradle.kts`. Our project bridges detection and remediation in a lightweight, reproducible web application."

### Slide 3 — Objectives & Definition of Done
- **Slide Bullets:**
  - Upload `.apk` with mandatory authorization confirmation.
  - Trigger asynchronous static security scan and track live progress.
  - View Findings Dashboard: Vulnerability, Location (`file:line`), Severity/CVSS, CWE, OWASP MASVS/MASTG, Evidence, and Fix Suggestion.
  - Export presentation-ready **Markdown** and **PDF** security reports.
  - Demonstrable end-to-end on practice targets (**DIVA** / **InsecureBankv2**).
- **Speaker Notes:**
  > "Our definition of done centers on a complete workflow: upload with consent, background static scanning, an interactive findings dashboard with file-and-line evidence, actionable remediation steps, and one-click PDF/Markdown reporting."

### Slide 4 — System Architecture
- **Slide Bullets:**
  - **Frontend:** React 18 + TypeScript + Vite (`Upload`, `ScanProgress`, `Dashboard`, `FindingDetail`, `ReportExport`, `Ethics` pages).
  - **Backend:** Python 3.12 + FastAPI REST API (`backend/app/main.py`).
  - **Analysis Engine:** MobSF REST API (primary) + built-in pure-Python static analyzer (automatic fallback).
  - **Persistence & Queue:** SQLAlchemy ORM (SQLite local dev / PostgreSQL production) + DB-backed async job worker (no Redis required).
  - **Deployment:** `docker-compose.yml` (MobSF + Backend + Frontend) and zero-Docker local dev mode.
- **Speaker Notes:**
  > "We deliberately kept the architecture simple: one FastAPI service and one React SPA. Scans run via a database-backed job queue so the minimal demo path works without Redis, while `docker-compose.yml` spins up MobSF, FastAPI, and Nginx/React together."

### Slide 5 — Secure Upload Handling & Quarantine Pipeline
- **Slide Bullets:**
  - Extension check (`.apk` only) + filename sanitization & path-traversal rejection (`..`).
  - Binary magic-byte check (`PK\x03\x04`) and mandatory `AndroidManifest.xml` archive verification.
  - Zip-bomb protection (entry count cap `20,000`, uncompressed size bound, zip-slip entry path validation).
  - SHA-256 hashing and storage in isolated quarantine (`0o400` permissions); **zero execution**.
- **Speaker Notes:**
  > "Accepting untrusted archives requires defensive coding. Before any analysis runs, `security.py` verifies ZIP magic bytes, rejects path traversal and zip-slip entries, bounds uncompressed size, computes SHA-256, and writes the APK into a non-executable quarantine directory."

### Slide 6 — Mandatory Authorization Gate & Audit Accountability
- **Slide Bullets:**
  - Exact required confirmation: *"I own this APK or have explicit written permission to test it. This APK is a practice target, not a third-party production app."*
  - Enforced in UI **and** at API boundary (`POST /api/scans/upload` → `HTTP 400`, `POST /api/scans/{id}/start` → `HTTP 403`).
  - `audit_logs` records `upload_rejected`, `upload_accepted`, `scan_started`, `scan_completed`, `scan_failed`, and `report_exported`.
- **Speaker Notes:**
  > "Client-side checkboxes alone are easy to bypass, so the FastAPI backend validates `authorization_confirmed` on both upload and scan execution, plus in the background worker itself. Even rejected attempts are recorded in `audit_logs` for instructor review."

### Slide 7 — Dual Static Analysis Engine (MobSF + Fallback)
- **Slide Bullets:**
  - **Primary Engine (MobSF):** `POST /api/v1/upload` → retrieve hash → `POST /api/v1/scan` → `POST /api/v1/report_json`.
  - **Fallback Engine (`builtin_fallback`):** Automatically engages if MobSF is unreachable or unconfigured.
  - Pure-Python binary **AXML decoder** reconstructs `AndroidManifest.xml` attributes and line numbers (`debuggable`, `allowBackup`, `usesCleartextTraffic`, exported components without permissions).
  - Static bytecode/resource scanner inspects `classes*.dex`, `res/xml/`, and `assets/` for weak crypto (`DES`, `RC4`, `ECB`, `MD5`), insecure WebViews, cleartext `http://` URLs, and redacted secret patterns.
- **Speaker Notes:**
  > "MobSF provides deep static analysis when running in Docker. If MobSF is unavailable during offline grading or local dev, our built-in fallback decodes binary AndroidManifest.xml AXML chunks directly in Python and scans DEX/resource strings so the app never fails silently."

### Slide 8 — Findings Normalization, CWE & OWASP MASVS Mapping
- **Slide Bullets:**
  - Unified finding model regardless of analyzer source (`mobsf` or `builtin_fallback`).
  - Normalized severities (`Critical`, `High`, `Medium`, `Low`, `Info`) with CVSS v3.x reference scores.
  - Mapped to **CWE IDs** (e.g., `CWE-489`, `CWE-319`, `CWE-798`, `CWE-926`) and **OWASP MASVS / MASTG** test IDs.
  - Evidence includes file path, line number (when determinable), and redacted pattern matches.
- **Speaker Notes:**
  > "Both MobSF outputs and fallback findings are passed through `enrich_finding()`. This guarantees consistent severity sorting, CWE IDs, and OWASP MASVS/MASTG references across the dashboard and exported reports."

### Slide 9 — Actionable Remediation Advisor
- **Slide Bullets:**
  - Every finding category maps to a structured deterministic template:
    1. **What the problem is**
    2. **Why it matters**
    3. **Concrete fix steps**
    4. **Code-level example** (`AndroidManifest.xml`, `build.gradle.kts`, `network_security_config.xml`, Kotlin/Java)
  - **Optional LLM Patch Endpoint** (`POST /api/findings/{id}/llm-remediate`): strictly behind `ENABLE_LLM_REMEDIATION=false` feature flag; 100% functional offline without API keys.
- **Speaker Notes:**
  > "Our remediation catalog covers common OWASP Mobile Top 10 flaws—debuggable builds, cleartext HTTP, exported components, weak crypto, insecure WebViews, SQL concatenation, and hardcoded secrets. We also included an optional LLM patch endpoint behind a feature flag, disabled by default so there are zero external API dependencies."

### Slide 10 — Report Export & Findings Dashboard
- **Slide Bullets:**
  - Interactive Dashboard: severity cards, search/filter bar, CVSS & MASVS badges, drill-down fix view.
  - **Markdown Export (`.md`):** Inline browser preview + download with Executive Summary, Severity Table, and Detailed Remediation.
  - **PDF Export (`.pdf`):** Styled ReportLab multi-section document with findings table, wrapped evidence, and monospace code examples.
- **Speaker Notes:**
  > "Once a scan finishes, users can filter findings by severity or keyword, inspect line-level evidence, and export either Markdown for Git issues or a formatted PDF report for course submission."

### Slide 11 — Verification, Testing & Live Demo Plan
- **Slide Bullets:**
  - **Automated Suite (`11 passed`):**
    - `test_auth_gate.py` — Upload/start rejection without consent + audit log verification.
    - `test_severity_mapping.py` — CVSS/severity normalization, CWE/MASVS, template completeness.
    - `test_scan_orchestration.py` — Path traversal, magic-byte validation, MobSF mock + fallback transition.
    - `test_e2e_practice_apk.py` — Full upload → scan → findings → Markdown/PDF export on a practice APK.
  - **Frontend Build:** `tsc -b && vite build` verified clean (`dist/`).
  - **Live Demo Target:** DIVA (`diva-beta.apk`) or InsecureBankv2 (`InsecureBankv2.apk`).
- **Speaker Notes:**
  > "We verified the system with 11 automated unit and end-to-end tests in pytest plus a clean TypeScript production build. Next, we will walk through a 5-minute live demonstration on an authorized practice APK."

### Slide 12 — Limitations, Future Work & Q&A
- **Slide Bullets:**
  - **Limitations:** Static-only scope (cannot observe runtime reflection, dynamic code loading, or obfuscated strings); regex secret matching can flag test placeholders; no multi-user auth/RBAC in v1.
  - **Future Work:** JADX AST/taint dataflow analysis, SARIF output for GitHub Code Scanning, third-party dependency/SBOM CVE lookup, and optional automated Gradle/PR remediation diffs.
- **Speaker Notes:**
  > "To wrap up honestly: static analysis cannot catch runtime-decrypted payloads or complex control-flow obfuscation, and regex rules require developer triage. In v2, we would add AST-based taint analysis, SARIF export for CI/CD, and dependency CVE scanning. Thank you—happy to take questions."

---

## 2. One-Page Findings Table Template

*(Reusable assessment template populated with representative DIVA / InsecureBankv2 practice-target categories; replace or append rows from exported scan results.)*

| Finding | Location | Severity | CWE / MASVS | Impact | Fix |
|---|---|---|---|---|---|
| **Application Built With `android:debuggable="true"`** | `AndroidManifest.xml` (`<application>`) | **High** (CVSS 7.8) | `CWE-489` / `MASVS-RESILIENCE-1` | Allows debugger attachment via JDWP and private app-data inspection via `run-as`. | Set `isDebuggable = false` in `release` `buildTypes` and remove `android:debuggable="true"` from `AndroidManifest.xml`. |
| **Application Backup Enabled (`android:allowBackup="true"`)** | `AndroidManifest.xml` (`<application>`) | **Medium** (CVSS 5.5) | `CWE-530` / `MASVS-STORAGE-2` | Enables extraction of SharedPreferences and local SQLite DBs via ADB/cloud backups. | Set `android:allowBackup="false"` or define strict `dataExtractionRules` / `fullBackupContent` exclusions. |
| **Exported Component Without Permission** | `AndroidManifest.xml` (`<activity>` / `<receiver>`) | **High** (CVSS 7.5) | `CWE-926` / `MASVS-PLATFORM-1` | Any installed app can send crafted Intents to invoke internal screens or actions. | Set `android:exported="false"` or protect with a `signature`-level `android:permission` and validate Intent inputs. |
| **Cleartext Network Traffic Permitted** | `AndroidManifest.xml` / `res/xml/network_security_config.xml` | **High** (CVSS 7.4) | `CWE-319` / `MASVS-NETWORK-1` | Exposes credentials and API payloads to network interception and MitM tampering. | Set `android:usesCleartextTraffic="false"`, enforce `cleartextTrafficPermitted="false"`, and use `https://`. |
| **Weak Symmetric Cipher (`DES` / `AES/ECB`)** | `classes.dex` (`Cipher.getInstance`) | **High** (CVSS 7.5) | `CWE-327` / `MASVS-CRYPTO-1` | Broken ciphers or ECB mode leak plaintext block patterns and lack message authenticity. | Migrate to `Cipher.getInstance("AES/GCM/NoPadding")` with fresh `SecureRandom` IVs and Android Keystore keys. |
| **Potential Hardcoded API Key / Credential** | `assets/*.properties` / `classes.dex` | **Critical** (CVSS 9.1) | `CWE-798` / `MASVS-STORAGE-1` | Anyone unpacking the APK can extract static secrets and abuse backend APIs. | Rotate the credential immediately, remove it from client code, and proxy privileged calls through a backend. |
| **Insecure WebView Configuration** | `classes.dex` (`WebSettings`) | **High** (CVSS 7.2) | `CWE-749` / `MASVS-PLATFORM-2` | Untrusted web pages may execute bridged native methods or access local `file://` content. | Disable `allowFileAccess` / `allowUniversalAccessFromFileURLs`, restrict JS to allowlisted HTTPS origins, and cancel SSL errors. |
| **Raw SQLite Query Execution (`rawQuery` / `execSQL`)** | `classes.dex` (DB helper class) | **High** (CVSS 8.1) | `CWE-89` / `MASVS-CODE-4` | Untrusted input concatenated into SQL can read or alter unauthorized local records. | Use parameterized `selectionArgs` (`?` placeholders) or Room `@Query` bindings. |
| **Predictable PRNG (`java.util.Random`)** | `classes.dex` | **Medium** (CVSS 5.0) | `CWE-338` / `MASVS-CRYPTO-2` | Predictable outputs weaken session tokens, OTPs, and cryptographic nonces. | Replace `java.util.Random` with `java.security.SecureRandom`. |
| **Verbose Diagnostic Logging (`Log.d` / `Log.v`)** | `classes.dex` | **Low** (CVSS 3.3) | `CWE-532` / `MASVS-STORAGE-2` | Sensitive debug state or PII may leak into system `logcat` buffers. | Strip `Log.d`/`Log.v` in release builds with R8/ProGuard `-assumenosideeffects` and never log secrets. |

---

## 3. 5-Minute Demo Script (Using DIVA or InsecureBankv2)

> **Prerequisite Practice Target:** Download the open-source practice APK **`diva-beta.apk`** (Payatu DIVA) or **`InsecureBankv2.apk`** (Dinesh Shetty InsecureBankv2) locally. Never substitute a third-party production APK.

### Pre-Demo Launch (Before Presentation Starts)
Choose **Docker Compose** (includes MobSF) or **No-Docker Dev Mode** (uses built-in static fallback):

```bash
# Option A — Docker Compose (MobSF + FastAPI + React)
docker compose up --build

# Option B — No-Docker Local Dev Mode
# Terminal 1 (Backend):
cd backend
.venv\Scripts\uvicorn app.main:app --port 8080   # macOS/Linux: .venv/bin/uvicorn app.main:app --port 8080

# Terminal 2 (Frontend):
cd frontend
npm run dev
```

Verify both services are ready:
- Frontend UI: `http://localhost:5173`
- Backend Health: `http://localhost:8080/api/health`

---

### Live Walkthrough (5 Minutes)

#### 0:00 – 0:45 | Ethics & Legal Scope (Slide 1 + `/ethics`)
1. Open `http://localhost:5173/ethics`.
2. State clearly: *"This tool is strictly for authorized targets—today we are scanning `diva-beta.apk` (or `InsecureBankv2.apk`), a deliberately vulnerable training app."*
3. Point out the four built-in safeguards: consent gate, read-only quarantine, static-only inspection (no `adb install` or Frida), and the live **Authorization & Scan Audit Log**.

#### 0:45 – 1:30 | Proving the Mandatory Authorization Gate
1. Go to `http://localhost:5173/` (**Upload & Scans**).
2. Select `diva-beta.apk` (or `InsecureBankv2.apk`) and leave the confirmation checkbox **unchecked** — show that **Run Static Security Scan** remains disabled.
3. Prove the backend enforces the same rule if someone bypasses the UI:
   ```bash
   curl -s -X POST http://localhost:8080/api/scans/upload \
     -F "file=@diva-beta.apk" \
     -F "authorization_confirmed=false"
   ```
   **Expected Response (`HTTP 400`):**
   ```json
   {"detail":"Authorization confirmation is mandatory before uploading or scanning an APK. Please confirm that you own the APK or have written permission and that it is a practice target."}
   ```

#### 1:30 – 2:30 | Authorized Upload & Static Scan Execution
1. Check the mandatory confirmation box:
   > *"I own this APK or have explicit written permission to test it. This APK is a practice target, not a third-party production app."*
2. Click **Run Static Security Scan**.
3. On `/scans/{id}/progress`, walk through the 4 status tiles:
   - **Quarantine & Consent:** Verified (with SHA-256 hash displayed)
   - **Job Queue:** Dispatched via DB-backed worker
   - **Static Analysis:** Shows `mobsf` (Docker mode) or `builtin_fallback` (local dev mode)
   - **Findings Detected:** Updates automatically when `status = COMPLETED`
4. Click **Open Findings Dashboard**.

#### 2:30 – 4:00 | Findings Dashboard & Concrete Remediation
1. Highlight the severity breakdown cards (`Critical`, `High`, `Medium`, `Low`) and filter by `High`.
2. Show real DIVA / InsecureBankv2 findings in the table:
   - Manifest misconfigurations (`android:allowBackup="true"`, `android:debuggable="true"`, exported activities/services/broadcast receivers without permissions such as DIVA's access-control activities or InsecureBankv2's `PostLogin` / `DoTransfer` components).
   - Bytecode/resource issues (hardcoded secret patterns, cleartext `http://` server endpoints in InsecureBankv2, weak `DES`/crypto or `rawQuery` SQLite patterns in DIVA).
3. Click **Fix →** on an exported component or `android:allowBackup="true"` finding.
4. Walk through the **Rule-Based Remediation Advisor**:
   - *What the problem is* & *Why it matters*
   - *Concrete fix steps*
   - *Code-level example* (e.g., setting `android:exported="false"` or `AES/GCM/NoPadding`).

#### 4:00 – 5:00 | Report Export & Audit Verification
1. Click **Export Report** (`/scans/{id}/reports`).
2. Click **Generate Markdown Report (.md)** — show the live preview table and remediation sections.
3. Click **Generate PDF Report (.pdf)** — download and open the formatted ReportLab PDF.
4. Navigate to **Ethics & Scope** (`/ethics`) and point out the audit trail showing `upload_rejected` (from the `curl` test), `upload_accepted`, `scan_completed`, and `report_exported` with timestamps and SHA-256 hashes.

---

## 4. Limitations and Future Work

### Current Limitations
- **Static Analysis Only (By Design):** Because uploaded APKs are never executed, the scanner cannot observe runtime behavior such as dynamically loaded DEX/native libraries, reflection-based API calls, or encrypted/obfuscated strings decrypted only in memory.
- **Pattern & Heuristic False Positives:** Regex-based secret scanning and string-table checks (`rawQuery`, `java.util.Random`) may flag benign test fixtures or safe wrappers without full control-flow context.
- **Fallback Depth vs. Full Decompilation:** When MobSF is offline, the built-in pure-Python fallback inspects `AndroidManifest.xml` (AXML), XML resources, and `classes*.dex` string tables rather than reconstructing full Java/Kotlin ASTs.
- **Academic Single-Tenant Scope:** Version 1 intentionally omits multi-user authentication, RBAC, and distributed worker scaling (e.g., Celery/Redis) in favor of a zero-dependency local demo path.

### Future Work
1. **AST & Taint-Flow Analysis:** Integrate `jadx` / Soot / FlowDroid static taint tracking to trace untrusted `Intent` extras and deep-link inputs directly to sensitive sinks (`rawQuery`, `WebView.loadUrl`, file I/O) with exact Java/Kotlin source line numbers.
2. **CI/CD & SARIF Export:** Add SARIF v2.1.0 report output so findings appear natively as inline annotations in GitHub Code Scanning and pull requests.
3. **Dependency & SBOM Vulnerability Checks:** Parse bundled Gradle/library metadata to flag known CVEs in third-party Android SDKs.
4. **Expanded Remediation Verification:** Add regression rules that verify whether a newly uploaded build (`v2.apk`) actually resolved previously reported Critical/High findings.
