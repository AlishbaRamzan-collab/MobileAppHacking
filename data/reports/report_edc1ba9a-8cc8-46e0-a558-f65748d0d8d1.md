# APK Security Assessment & Remediation Report

## 1. Executive Summary

- **Target APK:** `practice_diva_demo.apk`
- **Package Name:** `edu.course.practice.vulnapp`
- **Version:** `1.0-practice`
- **SHA-256:** `6b5d4c49d8c065ae9c8f05bf238ef2e654c1a3b420db9349696a9d32a7ad81c1`
- **Scan ID:** `edc1ba9a-8cc8-46e0-a558-f65748d0d8d1`
- **Analyzer Engine:** `builtin_fallback`
- **Generated At:** 2026-12-30 09:52:18 UTC

### Authorization & Ethical Scope Attestation
> Confirmed (`True`): I own this APK or have explicit written permission to test it. This APK is a practice target, not a third-party production app.

### Severity Breakdown

| Critical | High | Medium | Low | Info | Total |
|---:|---:|---:|---:|---:|---:|
| 1 | 7 | 4 | 0 | 0 | 12 |

## 2. Findings Summary Table

| # | Severity | CVSS | Vulnerability | CWE | OWASP MASVS / MASTG | Location |
|---:|---|---:|---|---|---|---|
| 1 | **Critical** | 9.1 | Potential Hardcoded API/Auth Secret Embedded in Code/Config | CWE-798 | MASVS-STORAGE-1 / MASTG-TEST-0005 | `assets/practice_config.properties:1` |
| 2 | **High** | 8.1 | Raw SQLite Execution API Detected | CWE-89 | MASVS-CODE-4 / MASTG-TEST-0026 | `classes.dex` |
| 3 | **High** | 7.8 | Application Built With android:debuggable="true" | CWE-489 | MASVS-RESILIENCE-1 / MASTG-TEST-0038 | `AndroidManifest.xml:3` |
| 4 | **High** | 7.5 | Exported Activity Without Permission: .UnprotectedAdminActivity | CWE-926 | MASVS-PLATFORM-1 / MASTG-TEST-0024 | `AndroidManifest.xml:4` |
| 5 | **High** | 7.5 | Weak Symmetric Cipher Reference (DES / RC4 / AES-ECB) | CWE-327 | MASVS-CRYPTO-1 / MASTG-TEST-0014 | `classes.dex` |
| 6 | **High** | 7.4 | Cleartext Traffic Explicitly Allowed (android:usesCleartextTraffic="true") | CWE-319 | MASVS-NETWORK-1 / MASTG-TEST-0019 | `AndroidManifest.xml:3` |
| 7 | **High** | 7.4 | Network Security Config Permits Cleartext Traffic | CWE-319 | MASVS-NETWORK-1 / MASTG-TEST-0019 | `res/xml/network_security_config.xml:3` |
| 8 | **High** | 7.2 | Permissive WebView JavaScript or File Access API | CWE-749 | MASVS-PLATFORM-2 / MASTG-TEST-0027 | `classes.dex` |
| 9 | **Medium** | 5.9 | Hardcoded Cleartext HTTP Endpoint | CWE-319 | MASVS-NETWORK-1 / MASTG-TEST-0019 | `classes.dex` |
| 10 | **Medium** | 5.5 | Application Backup Enabled (android:allowBackup="true") | CWE-530 | MASVS-STORAGE-2 / MASTG-TEST-0009 | `AndroidManifest.xml:3` |
| 11 | **Medium** | 5.3 | Deprecated Hash Algorithm Reference (MD5 / SHA-1) | CWE-328 | MASVS-CRYPTO-1 / MASTG-TEST-0014 | `classes.dex` |
| 12 | **Medium** | 5.0 | Non-Cryptographic PRNG (java.util.Random) | CWE-338 | MASVS-CRYPTO-2 / MASTG-TEST-0016 | `classes.dex` |

## 3. Detailed Findings & Remediation Advice

### 1. Potential Hardcoded API/Auth Secret Embedded in Code/Config

- **Severity:** Critical (CVSS 9.1)
- **CWE:** CWE-798
- **OWASP Mapping:** MASVS-STORAGE-1 / MASTG-TEST-0005
- **Location:** `assets/practice_config.properties:1`
- **Evidence:** `Hardcoded API/Auth Secret pattern detected: PRAC...7890`

**What the problem is:**
Static pattern analysis identified a potential hardcoded API key, private key, or credential embedded inside the APK package.

**Why it matters:**
Anyone who unpacks the APK with standard archive or decompilation tools can extract embedded credentials and abuse backend APIs or cloud accounts.

**Concrete fix steps:**
1. Rotate and revoke the exposed credential immediately in the provider console.
2. Move privileged third-party API calls to a backend proxy that holds secrets server-side.
3. Use short-lived OAuth tokens and Android Keystore for client-side session secrets.

**Recommended code / config example:**
```
// Bad: hardcoded secret in client
// const val API_SECRET = "sk_live_..."

// Good: authenticate user via backend proxy with short-lived token
val response = apiClient.fetchViaBackendProxy(bearerToken = sessionManager.accessToken())
```

### 2. Raw SQLite Execution API Detected

- **Severity:** High (CVSS 8.1)
- **CWE:** CWE-89
- **OWASP Mapping:** MASVS-CODE-4 / MASTG-TEST-0026
- **Location:** `classes.dex`
- **Evidence:** `Found raw SQLite API; verify parameterized selectionArgs are used: `rawQuery``

**What the problem is:**
Raw SQL APIs (`rawQuery` / `execSQL`) appear alongside dynamic input patterns.

**Why it matters:**
Untrusted Intent extras, deep links, or ContentProvider arguments concatenated into raw SQL can read or modify unauthorized local database records.

**Concrete fix steps:**
1. Use parameterized queries (`selectionArgs`) or Room DAO `@Query` bindings.
2. Never concatenate user-controlled strings directly into SQL statements.

**Recommended code / config example:**
```
// Safe parameterized query
db.rawQuery("SELECT id, name FROM notes WHERE owner = ?", arrayOf(username))
```

### 3. Application Built With android:debuggable="true"

- **Severity:** High (CVSS 7.8)
- **CWE:** CWE-489
- **OWASP Mapping:** MASVS-RESILIENCE-1 / MASTG-TEST-0038
- **Location:** `AndroidManifest.xml:3`
- **Evidence:** `<application ... android:debuggable="true">`

**What the problem is:**
The application sets android:debuggable="true" in AndroidManifest.xml, allowing attackers with physical or ADB access to attach debuggers, inspect memory, and dump app data.

**Why it matters:**
A debuggable production or shared APK exposes runtime internals via JDWP, lets tools use `run-as` to read private app storage, and undermines runtime integrity controls.

**Concrete fix steps:**
1. Remove `android:debuggable="true"` from `<application>` in `AndroidManifest.xml`.
2. Let Gradle manage debuggability per build type (`isDebuggable = false` in `release`).
3. Verify release APKs in CI before distribution using `aapt2 dump badging`.

**Recommended code / config example:**
```
// app/build.gradle.kts
buildTypes {
    release {
        isDebuggable = false
        isMinifyEnabled = true
    }
}
```

### 4. Exported Activity Without Permission: .UnprotectedAdminActivity

- **Severity:** High (CVSS 7.5)
- **CWE:** CWE-926
- **OWASP Mapping:** MASVS-PLATFORM-1 / MASTG-TEST-0024
- **Location:** `AndroidManifest.xml:4`
- **Evidence:** `<activity android:name=".UnprotectedAdminActivity" android:exported="true" /> (no permission attribute)`

**What the problem is:**
An Activity, Service, BroadcastReceiver, or ContentProvider is exported (`android:exported="true"` or implicitly exported) without requiring a signature/custom permission.

**Why it matters:**
Any third-party app installed on the device can send crafted Intents or query ContentProviders to trigger privileged actions, bypass authentication screens, or leak data.

**Concrete fix steps:**
1. Set `android:exported="false"` on internal components not meant for external apps.
2. If external invocation is required, protect the component with a `signature`-level `android:permission`.
3. Validate and sanitize all incoming Intent extras, URIs, and caller identities.

**Recommended code / config example:**
```
<!-- AndroidManifest.xml -->
<activity
    android:name=".InternalAdminActivity"
    android:exported="false" />

<!-- Or require signature permission for cross-app use -->
<service
    android:name=".SyncService"
    android:exported="true"
    android:permission="com.example.app.permission.INTERNAL_SYNC" />
```

### 5. Weak Symmetric Cipher Reference (DES / RC4 / AES-ECB)

- **Severity:** High (CVSS 7.5)
- **CWE:** CWE-327
- **OWASP Mapping:** MASVS-CRYPTO-1 / MASTG-TEST-0014
- **Location:** `classes.dex`
- **Evidence:** `Found weak cipher transformation string in bytecode/strings: `Cipher.getInstance("DES"``

**What the problem is:**
The binary references deprecated symmetric algorithms or insecure block cipher modes (such as DES, 3DES, RC4, or AES/ECB).

**Why it matters:**
DES and RC4 are cryptographically broken, and ECB mode leaks plaintext patterns across identical blocks without providing integrity or authentication.

**Concrete fix steps:**
1. Replace DES/3DES/RC4/ECB with authenticated encryption using `AES/GCM/NoPadding`.
2. Generate fresh random IVs per encryption call using `SecureRandom` or Android Keystore.
3. Never hardcode static encryption keys or static IVs in app source code.

**Recommended code / config example:**
```
// Kotlin secure AES-GCM example
val cipher = Cipher.getInstance("AES/GCM/NoPadding")
val spec = GCMParameterSpec(128, ivBytes)
cipher.init(Cipher.ENCRYPT_MODE, secretKey, spec)
```

### 6. Cleartext Traffic Explicitly Allowed (android:usesCleartextTraffic="true")

- **Severity:** High (CVSS 7.4)
- **CWE:** CWE-319
- **OWASP Mapping:** MASVS-NETWORK-1 / MASTG-TEST-0019
- **Location:** `AndroidManifest.xml:3`
- **Evidence:** `<application ... android:usesCleartextTraffic="true">`

**What the problem is:**
The app enables `android:usesCleartextTraffic="true"` or embeds unencrypted `http://` endpoints, exposing traffic in transit to eavesdropping and modification.

**Why it matters:**
Attackers on the same Wi-Fi network or rogue access points can intercept credentials, tokens, and API payloads or inject malicious responses over plaintext HTTP.

**Concrete fix steps:**
1. Set `android:usesCleartextTraffic="false"` in `AndroidManifest.xml`.
2. Define a strict `res/xml/network_security_config.xml` with `cleartextTrafficPermitted="false"`.
3. Migrate all hardcoded `http://` endpoints to `https://` with TLS 1.2+.

**Recommended code / config example:**
```
<!-- res/xml/network_security_config.xml -->
<network-security-config>
    <base-config cleartextTrafficPermitted="false" />
</network-security-config>
```

### 7. Network Security Config Permits Cleartext Traffic

- **Severity:** High (CVSS 7.4)
- **CWE:** CWE-319
- **OWASP Mapping:** MASVS-NETWORK-1 / MASTG-TEST-0019
- **Location:** `res/xml/network_security_config.xml:3`
- **Evidence:** `cleartextTrafficPermitted="true"`

**What the problem is:**
The app enables `android:usesCleartextTraffic="true"` or embeds unencrypted `http://` endpoints, exposing traffic in transit to eavesdropping and modification.

**Why it matters:**
Attackers on the same Wi-Fi network or rogue access points can intercept credentials, tokens, and API payloads or inject malicious responses over plaintext HTTP.

**Concrete fix steps:**
1. Set `android:usesCleartextTraffic="false"` in `AndroidManifest.xml`.
2. Define a strict `res/xml/network_security_config.xml` with `cleartextTrafficPermitted="false"`.
3. Migrate all hardcoded `http://` endpoints to `https://` with TLS 1.2+.

**Recommended code / config example:**
```
<!-- res/xml/network_security_config.xml -->
<network-security-config>
    <base-config cleartextTrafficPermitted="false" />
</network-security-config>
```

### 8. Permissive WebView JavaScript or File Access API

- **Severity:** High (CVSS 7.2)
- **CWE:** CWE-749
- **OWASP Mapping:** MASVS-PLATFORM-2 / MASTG-TEST-0027
- **Location:** `classes.dex`
- **Evidence:** `Found WebView API requiring origin & file-access hardening: `setJavaScriptEnabled``

**What the problem is:**
WebView settings enable JavaScript, file access, JavaScript bridges, or bypass SSL errors, creating XSS-to-native-code and local-file-disclosure risks.

**Why it matters:**
Untrusted web content rendered in a permissive WebView can read local files (`file://`), invoke exposed `@JavascriptInterface` methods, or bypass TLS certificate validation.

**Concrete fix steps:**
1. Disable `allowFileAccess`, `allowContentAccess`, and `allowUniversalAccessFromFileURLs`.
2. Only enable `javaScriptEnabled = true` when strictly necessary and enforce an origin allowlist.
3. Never call `handler.proceed()` inside `onReceivedSslError()`; cancel the request on TLS errors.

**Recommended code / config example:**
```
webView.settings.apply {
    javaScriptEnabled = false
    allowFileAccess = false
    allowContentAccess = false
    allowFileAccessFromFileURLs = false
    allowUniversalAccessFromFileURLs = false
}
```

### 9. Hardcoded Cleartext HTTP Endpoint

- **Severity:** Medium (CVSS 5.9)
- **CWE:** CWE-319
- **OWASP Mapping:** MASVS-NETWORK-1 / MASTG-TEST-0019
- **Location:** `classes.dex`
- **Evidence:** `Cleartext endpoint reference: http://practice-target.local/api/login`

**What the problem is:**
The app enables `android:usesCleartextTraffic="true"` or embeds unencrypted `http://` endpoints, exposing traffic in transit to eavesdropping and modification.

**Why it matters:**
Attackers on the same Wi-Fi network or rogue access points can intercept credentials, tokens, and API payloads or inject malicious responses over plaintext HTTP.

**Concrete fix steps:**
1. Set `android:usesCleartextTraffic="false"` in `AndroidManifest.xml`.
2. Define a strict `res/xml/network_security_config.xml` with `cleartextTrafficPermitted="false"`.
3. Migrate all hardcoded `http://` endpoints to `https://` with TLS 1.2+.

**Recommended code / config example:**
```
<!-- res/xml/network_security_config.xml -->
<network-security-config>
    <base-config cleartextTrafficPermitted="false" />
</network-security-config>
```

### 10. Application Backup Enabled (android:allowBackup="true")

- **Severity:** Medium (CVSS 5.5)
- **CWE:** CWE-530
- **OWASP Mapping:** MASVS-STORAGE-2 / MASTG-TEST-0009
- **Location:** `AndroidManifest.xml:3`
- **Evidence:** `<application ... android:allowBackup="true">`

**What the problem is:**
The manifest permits full ADB or cloud backup of private application files and SharedPreferences, potentially exposing session tokens or local databases.

**Why it matters:**
Anyone with unlocked USB debugging can run `adb backup` (on target SDK < 31 or legacy flows) or extract cloud-synced backup data containing sensitive local app state.

**Concrete fix steps:**
1. Set `android:allowBackup="false"` in `AndroidManifest.xml` if backup is unnecessary.
2. If backups are required, configure `android:dataExtractionRules` and `android:fullBackupContent` to exclude sensitive files.
3. Encrypt sensitive local values using EncryptedSharedPreferences / Android Keystore.

**Recommended code / config example:**
```
<!-- AndroidManifest.xml -->
<application
    android:allowBackup="false"
    android:dataExtractionRules="@xml/data_extraction_rules"
    android:fullBackupContent="@xml/backup_rules" />
```

### 11. Deprecated Hash Algorithm Reference (MD5 / SHA-1)

- **Severity:** Medium (CVSS 5.3)
- **CWE:** CWE-328
- **OWASP Mapping:** MASVS-CRYPTO-1 / MASTG-TEST-0014
- **Location:** `classes.dex`
- **Evidence:** `Found MD5 or SHA-1 digest pattern: `MessageDigest.getInstance("MD5")``

**What the problem is:**
The application references MD5 or SHA-1, which are vulnerable to collision attacks.

**Why it matters:**
Using MD5 or SHA-1 for integrity checks, signatures, or password derivation allows collision/preimage weaknesses and fast offline brute-forcing.

**Concrete fix steps:**
1. Replace `MessageDigest.getInstance("MD5")` or `"SHA-1"` with `"SHA-256"` or `"SHA-512"`.
2. For password hashing or key derivation, use Argon2id, bcrypt, or PBKDF2WithHmacSHA256.

**Recommended code / config example:**
```
val digest = MessageDigest.getInstance("SHA-256")
val hash = digest.digest(inputBytes)
```

### 12. Non-Cryptographic PRNG (java.util.Random)

- **Severity:** Medium (CVSS 5.0)
- **CWE:** CWE-338
- **OWASP Mapping:** MASVS-CRYPTO-2 / MASTG-TEST-0016
- **Location:** `classes.dex`
- **Evidence:** `Found java.util.Random usage; verify not used for tokens or crypto: `java/util/Random``

**What the problem is:**
The app references `java.util.Random`, which uses a deterministic linear congruential generator unsuitable for tokens, nonces, or cryptographic material.

**Why it matters:**
Outputs from `java.util.Random` can be predicted after observing a small number of values, weakening CSRF tokens, OTPs, session IDs, and IVs.

**Concrete fix steps:**
1. Replace `java.util.Random` with `java.security.SecureRandom` for any security-sensitive randomness.
2. Do not seed `SecureRandom` with predictable timestamps or constant values.

**Recommended code / config example:**
```
val secureRandom = java.security.SecureRandom()
val tokenBytes = ByteArray(32)
secureRandom.nextBytes(tokenBytes)
```
