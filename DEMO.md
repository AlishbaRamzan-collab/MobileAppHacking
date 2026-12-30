# 5-Minute Live Presentation & Demo Script (`DEMO.md`)

**Target Audience:** Course Instructor / Security Grading Panel  
**Practice Targets:** Deliberately vulnerable practice APK (`practice_diva_demo.apk`, or open-source **DIVA** / **InjuredAndroid** / **OWASP UnCrackable**)

---

## Pre-Demo Setup (Before Presenting)

Start either Docker Compose or local dev mode:

```bash
# Option A: Docker Compose (starts MobSF + Backend + Frontend)
docker compose up --build

# Option B: No-Docker Local Dev Mode
# Terminal 1 (Backend):
cd backend
uvicorn app.main:app --port 8080

# Terminal 2 (Frontend):
cd frontend
npm run dev
```

Generate a local practice APK fixture (if you don't already have DIVA/UnCrackable downloaded):
```bash
cd backend
python scripts/generate_sample_report.py --write-apk ../sample_reports/practice_demo.apk
```
*(Or use your downloaded `diva-beta.apk` / `UnCrackable-Level1.apk`.)*

---

## Minute-by-Minute Presentation Script

### 0:00 – 0:45 | Problem, Ethics & Architecture
1. Open `http://localhost:5173/ethics` in the browser.
2. Explain the goal: help Android developers catch static security misconfigurations early and get **concrete code-level fixes**, while enforcing strict ethical boundaries.
3. Point out the **Ethics & Scope** statement: static-only analysis, no APK execution, no Play Store scraping, and mandatory audit logging.

### 0:45 – 1:30 | Authorization Gate Verification (Guardrail Demo)
1. Navigate to `http://localhost:5173/` (**Upload & Scans**).
2. Select `practice_demo.apk` (or `diva-beta.apk`) **without** checking the authorization box.
3. Point out that the UI disables the scan button until confirmed.
4. *(Optional API guardrail proof in terminal)*:
   ```bash
   curl -s -X POST http://localhost:8080/api/scans/upload \
     -F "file=@sample_reports/practice_demo.apk" \
     -F "authorization_confirmed=false"
   ```
   **Expected output:**
   ```json
   {"detail":"Authorization confirmation is mandatory before uploading or scanning an APK. Please confirm that you own the APK or have written permission and that it is a practice target."}
   ```

### 1:30 – 2:30 | Upload & Static Scan Execution
1. Check the mandatory confirmation box:
   > *"I own this APK or have explicit written permission to test it. This APK is a practice target, not a third-party production app."*
2. Click **Run Static Security Scan**.
3. Show the **Scan Progress** screen (`/scans/{id}/progress`):
   - Quarantine & SHA-256 verification
   - DB-backed queue dispatch
   - Analyzer engine indicator (`mobsf` when MobSF container is up, or `builtin_fallback` in offline/no-Docker mode).
4. Once `status = COMPLETED`, click **Open Findings Dashboard**.

### 2:30 – 4:00 | Findings Dashboard & Actionable Remediation
1. Show the severity summary cards (`Critical`, `High`, `Medium`, `Low`) and filter by `High`.
2. Point out the columns: **Vulnerability**, **Location (`AndroidManifest.xml:4`, `classes.dex`)**, **Severity & CVSS**, **CWE**, **OWASP MASVS / MASTG**, and **Evidence**.
3. Click **Fix →** on `Application Built With android:debuggable="true"` (or `Exported Activity Without Permission`).
4. Walk through the **Rule-Based Remediation Advisor**:
   - *What the problem is*
   - *Why it matters*
   - *Concrete fix steps*
   - *Code-level Kotlin / XML fix example*
5. Mention that the **Optional AI Patch Suggestion** section is cleanly feature-flagged off by default (`ENABLE_LLM_REMEDIATION=false`) so the app works 100% deterministically without external API keys.

### 4:00 – 5:00 | Report Export & Audit Trail
1. Click **Export Report** (`/scans/{id}/reports`).
2. Click **Generate Markdown Report (.md)** — show the inline preview with the severity table, findings table, and remediation steps.
3. Click **Generate PDF Report (.pdf)** and download the PDF to show formatted output.
4. Visit **Ethics & Scope** (`/ethics`) and refresh to show the **Audit Log** recording `upload_rejected` (from step 2), `upload_accepted`, `scan_completed`, and `report_exported` with SHA-256 hashes and timestamps.
