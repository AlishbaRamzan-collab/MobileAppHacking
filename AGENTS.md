# AGENTS.md — Engineering, Security & Ethics Rules

This repository implements the **APK Vulnerability Scanner & Remediation Advisor**, an academic static-analysis web application for Android APKs. All contributors and automated coding agents MUST obey the following rules without exception.

## Mandatory Security & Ethics Rules

1. **Never scan a real third-party APK.**
   - Only scan APKs you own, authored for coursework, or deliberately vulnerable practice targets (such as DIVA, InsecureBankv2, Injured Android, or OWASP UnCrackable) with explicit permission.
   - Never add features that download, scrape, or fetch APKs from the Google Play Store or third-party app stores.

2. **Never bypass the authorization checkbox.**
   - Every scan request MUST carry explicit user confirmation:
     `"I own this APK or have explicit written permission to test it. This APK is a practice target, not a third-party production app."`
   - The backend must reject any upload or scan trigger without this confirmation (HTTP 400/422) and record every confirmation in the `audit_logs` table.

3. **Never execute the uploaded APK.**
   - Perform **static analysis only** (MobSF static scan API, manifest/AXML parsing, ZIP/DEX/resource inspection).
   - Never invoke `adb install`, emulators, Frida, dynamic instrumentation, or execute any binary/script extracted from an uploaded APK.
   - Quarantine all uploads outside executable paths with sanitized filenames, magic-byte validation, zip-bomb bounds, and strict size limits.

4. **Always cite the file path and line number for findings when available.**
   - Every finding record should populate `file_path` (e.g., `AndroidManifest.xml`, `res/xml/network_security_config.xml`, `sources/com/example/Crypto.java`) and `line_number` when determinable from the analyzer or manifest parser, along with concrete `evidence`.

5. **Keep fixes actionable and specific.**
   - Every finding category must map to a structured remediation template containing:
     - **What the problem is**
     - **Why it matters**
     - **Concrete fix steps**
     - **A code-level example** (XML / Kotlin / Java)
   - Never include features that test or replay extracted secrets against live third-party APIs.
   - Never hardcode API keys or secrets in the repository; use `.env` (gitignored) and `.env.example`.
