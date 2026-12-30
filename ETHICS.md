# Ethics, Legal Scope & Authorized Use Policy

**Project:** APK Vulnerability Scanner & Remediation Advisor  
**Context:** Academic Mobile Application Security Coursework

---

## 1. Authorized Testing Only

This application performs **static security analysis** on Android Package (`.apk`) files for educational and defensive remediation purposes. By using this software, you affirm that every APK submitted for analysis satisfies **at least one** of the following conditions:

1. You are the original developer or legal owner of the application;
2. You hold explicit, written authorization from the application owner to perform static security assessment; or
3. The target is an open-source, **deliberately vulnerable practice application** distributed specifically for security education, such as:
   - **DIVA** (Damn Insecure and Vulnerable App)
   - **OWASP UnCrackable** (MSTG Hacking Playground)
   - **InsecureBankv2**
   - **InjuredAndroid**

Testing third-party production applications without explicit permission may violate the Computer Fraud and Abuse Act (CFAA, 18 U.S.C. § 1030), the Computer Misuse Act, GDPR/intellectual property reverse-engineering provisions, or equivalent cybercrime statutes in your jurisdiction.

---

## 2. Built-in Technical Safeguards

To enforce responsible academic use by design, this application implements the following mandatory controls:

- **Explicit Pre-Scan Confirmation Gate:** No file upload or scan can start unless the user confirms:
  > *"I own this APK or have explicit written permission to test it. This APK is a practice target, not a third-party production app."*
  The backend rejects unconfirmed requests at the API boundary (`HTTP 400`).
- **Immutable Audit Logging:** Every upload attempt (accepted or rejected), scan trigger, completion, and report export is logged with timestamp, sanitized filename, SHA-256 hash, and confirmation status.
- **Static Analysis Only — Zero Execution:** Uploaded APKs are validated (`.apk` extension, ZIP magic bytes, size limits, path traversal protection), quarantined with non-executable permissions, and inspected statically. The system **never** installs, emulates, instruments (e.g., via Frida), or executes uploaded APKs.
- **No Secret Validation or Exploitation:** Any potential hardcoded credentials detected during static pattern scanning are reported strictly for developer remediation (redacted in UI/reports where appropriate). The tool **never** connects to or tests extracted tokens against third-party services.
- **No App Store Scraping:** There is no feature to fetch or download real production APKs from Google Play or external mirrors.

---

## 3. Responsible Disclosure & Course Conduct

If you discover a real vulnerability in software you are authorized to test, report it through the vendor's coordinated vulnerability disclosure (CVD) channel. Never publish exploit scripts, active credentials, or unpatched vulnerabilities from unauthorized targets.
