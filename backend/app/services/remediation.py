import json
from dataclasses import dataclass
from typing import Any

import httpx

from app.config import Settings


@dataclass(frozen=True)
class RemediationTemplate:
    category: str
    default_title: str
    default_severity: str
    default_cvss: float
    cwe_id: str
    masvs_id: str
    summary: str
    why: str
    steps: list[str]
    code_example: str


REMEDIATION_CATALOG: dict[str, RemediationTemplate] = {
    "debuggable_app": RemediationTemplate(
        category="debuggable_app",
        default_title="Application Is Built With android:debuggable=\"true\"",
        default_severity="High",
        default_cvss=7.8,
        cwe_id="CWE-489",
        masvs_id="MASVS-RESILIENCE-1 / MASTG-TEST-0038",
        summary=(
            "The application sets android:debuggable=\"true\" in AndroidManifest.xml, allowing "
            "attackers with physical or ADB access to attach debuggers, inspect memory, and dump app data."
        ),
        why=(
            "A debuggable production or shared APK exposes runtime internals via JDWP, lets tools use "
            "`run-as` to read private app storage, and undermines runtime integrity controls."
        ),
        steps=[
            "Remove `android:debuggable=\"true\"` from `<application>` in `AndroidManifest.xml`.",
            "Let Gradle manage debuggability per build type (`isDebuggable = false` in `release`).",
            "Verify release APKs in CI before distribution using `aapt2 dump badging`.",
        ],
        code_example=(
            "// app/build.gradle.kts\n"
            "buildTypes {\n"
            "    release {\n"
            "        isDebuggable = false\n"
            "        isMinifyEnabled = true\n"
            "    }\n"
            "}"
        ),
    ),
    "allow_backup": RemediationTemplate(
        category="allow_backup",
        default_title="Application Backup Enabled (android:allowBackup=\"true\")",
        default_severity="Medium",
        default_cvss=5.5,
        cwe_id="CWE-530",
        masvs_id="MASVS-STORAGE-2 / MASTG-TEST-0009",
        summary=(
            "The manifest permits full ADB or cloud backup of private application files and "
            "SharedPreferences, potentially exposing session tokens or local databases."
        ),
        why=(
            "Anyone with unlocked USB debugging can run `adb backup` (on target SDK < 31 or legacy flows) "
            "or extract cloud-synced backup data containing sensitive local app state."
        ),
        steps=[
            "Set `android:allowBackup=\"false\"` in `AndroidManifest.xml` if backup is unnecessary.",
            "If backups are required, configure `android:dataExtractionRules` and `android:fullBackupContent` to exclude sensitive files.",
            "Encrypt sensitive local values using EncryptedSharedPreferences / Android Keystore.",
        ],
        code_example=(
            "<!-- AndroidManifest.xml -->\n"
            "<application\n"
            "    android:allowBackup=\"false\"\n"
            "    android:dataExtractionRules=\"@xml/data_extraction_rules\"\n"
            "    android:fullBackupContent=\"@xml/backup_rules\" />"
        ),
    ),
    "cleartext_traffic": RemediationTemplate(
        category="cleartext_traffic",
        default_title="Cleartext Network Traffic Permitted",
        default_severity="High",
        default_cvss=7.4,
        cwe_id="CWE-319",
        masvs_id="MASVS-NETWORK-1 / MASTG-TEST-0019",
        summary=(
            "The app enables `android:usesCleartextTraffic=\"true\"` or embeds unencrypted `http://` "
            "endpoints, exposing traffic in transit to eavesdropping and modification."
        ),
        why=(
            "Attackers on the same Wi-Fi network or rogue access points can intercept credentials, "
            "tokens, and API payloads or inject malicious responses over plaintext HTTP."
        ),
        steps=[
            "Set `android:usesCleartextTraffic=\"false\"` in `AndroidManifest.xml`.",
            "Define a strict `res/xml/network_security_config.xml` with `cleartextTrafficPermitted=\"false\"`.",
            "Migrate all hardcoded `http://` endpoints to `https://` with TLS 1.2+.",
        ],
        code_example=(
            "<!-- res/xml/network_security_config.xml -->\n"
            "<network-security-config>\n"
            "    <base-config cleartextTrafficPermitted=\"false\" />\n"
            "</network-security-config>"
        ),
    ),
    "exported_component": RemediationTemplate(
        category="exported_component",
        default_title="Exported Android Component Without Access Permission",
        default_severity="High",
        default_cvss=7.5,
        cwe_id="CWE-926",
        masvs_id="MASVS-PLATFORM-1 / MASTG-TEST-0024",
        summary=(
            "An Activity, Service, BroadcastReceiver, or ContentProvider is exported (`android:exported=\"true\"` "
            "or implicitly exported) without requiring a signature/custom permission."
        ),
        why=(
            "Any third-party app installed on the device can send crafted Intents or query ContentProviders "
            "to trigger privileged actions, bypass authentication screens, or leak data."
        ),
        steps=[
            "Set `android:exported=\"false\"` on internal components not meant for external apps.",
            "If external invocation is required, protect the component with a `signature`-level `android:permission`.",
            "Validate and sanitize all incoming Intent extras, URIs, and caller identities.",
        ],
        code_example=(
            "<!-- AndroidManifest.xml -->\n"
            "<activity\n"
            "    android:name=\".InternalAdminActivity\"\n"
            "    android:exported=\"false\" />\n\n"
            "<!-- Or require signature permission for cross-app use -->\n"
            "<service\n"
            "    android:name=\".SyncService\"\n"
            "    android:exported=\"true\"\n"
            "    android:permission=\"com.example.app.permission.INTERNAL_SYNC\" />"
        ),
    ),
    "weak_crypto": RemediationTemplate(
        category="weak_crypto",
        default_title="Weak or Deprecated Cryptographic Algorithm / Mode",
        default_severity="High",
        default_cvss=7.5,
        cwe_id="CWE-327",
        masvs_id="MASVS-CRYPTO-1 / MASTG-TEST-0014",
        summary=(
            "The binary references deprecated symmetric algorithms or insecure block cipher modes "
            "(such as DES, 3DES, RC4, or AES/ECB)."
        ),
        why=(
            "DES and RC4 are cryptographically broken, and ECB mode leaks plaintext patterns across "
            "identical blocks without providing integrity or authentication."
        ),
        steps=[
            "Replace DES/3DES/RC4/ECB with authenticated encryption using `AES/GCM/NoPadding`.",
            "Generate fresh random IVs per encryption call using `SecureRandom` or Android Keystore.",
            "Never hardcode static encryption keys or static IVs in app source code.",
        ],
        code_example=(
            "// Kotlin secure AES-GCM example\n"
            "val cipher = Cipher.getInstance(\"AES/GCM/NoPadding\")\n"
            "val spec = GCMParameterSpec(128, ivBytes)\n"
            "cipher.init(Cipher.ENCRYPT_MODE, secretKey, spec)"
        ),
    ),
    "weak_hash": RemediationTemplate(
        category="weak_hash",
        default_title="Deprecated Cryptographic Hash Algorithm (MD5 / SHA-1)",
        default_severity="Medium",
        default_cvss=5.3,
        cwe_id="CWE-328",
        masvs_id="MASVS-CRYPTO-1 / MASTG-TEST-0014",
        summary="The application references MD5 or SHA-1, which are vulnerable to collision attacks.",
        why=(
            "Using MD5 or SHA-1 for integrity checks, signatures, or password derivation allows "
            "collision/preimage weaknesses and fast offline brute-forcing."
        ),
        steps=[
            "Replace `MessageDigest.getInstance(\"MD5\")` or `\"SHA-1\"` with `\"SHA-256\"` or `\"SHA-512\"`.",
            "For password hashing or key derivation, use Argon2id, bcrypt, or PBKDF2WithHmacSHA256.",
        ],
        code_example=(
            "val digest = MessageDigest.getInstance(\"SHA-256\")\n"
            "val hash = digest.digest(inputBytes)"
        ),
    ),
    "insecure_webview": RemediationTemplate(
        category="insecure_webview",
        default_title="Insecure WebView Configuration",
        default_severity="High",
        default_cvss=7.2,
        cwe_id="CWE-749",
        masvs_id="MASVS-PLATFORM-2 / MASTG-TEST-0027",
        summary=(
            "WebView settings enable JavaScript, file access, JavaScript bridges, or bypass SSL errors, "
            "creating XSS-to-native-code and local-file-disclosure risks."
        ),
        why=(
            "Untrusted web content rendered in a permissive WebView can read local files (`file://`), "
            "invoke exposed `@JavascriptInterface` methods, or bypass TLS certificate validation."
        ),
        steps=[
            "Disable `allowFileAccess`, `allowContentAccess`, and `allowUniversalAccessFromFileURLs`.",
            "Only enable `javaScriptEnabled = true` when strictly necessary and enforce an origin allowlist.",
            "Never call `handler.proceed()` inside `onReceivedSslError()`; cancel the request on TLS errors.",
        ],
        code_example=(
            "webView.settings.apply {\n"
            "    javaScriptEnabled = false\n"
            "    allowFileAccess = false\n"
            "    allowContentAccess = false\n"
            "    allowFileAccessFromFileURLs = false\n"
            "    allowUniversalAccessFromFileURLs = false\n"
            "}"
        ),
    ),
    "hardcoded_secret": RemediationTemplate(
        category="hardcoded_secret",
        default_title="Potential Hardcoded Secret or API Credential",
        default_severity="Critical",
        default_cvss=9.1,
        cwe_id="CWE-798",
        masvs_id="MASVS-STORAGE-1 / MASTG-TEST-0005",
        summary=(
            "Static pattern analysis identified a potential hardcoded API key, private key, or "
            "credential embedded inside the APK package."
        ),
        why=(
            "Anyone who unpacks the APK with standard archive or decompilation tools can extract "
            "embedded credentials and abuse backend APIs or cloud accounts."
        ),
        steps=[
            "Rotate and revoke the exposed credential immediately in the provider console.",
            "Move privileged third-party API calls to a backend proxy that holds secrets server-side.",
            "Use short-lived OAuth tokens and Android Keystore for client-side session secrets.",
        ],
        code_example=(
            "// Bad: hardcoded secret in client\n"
            "// const val API_SECRET = \"sk_live_...\"\n\n"
            "// Good: authenticate user via backend proxy with short-lived token\n"
            "val response = apiClient.fetchViaBackendProxy(bearerToken = sessionManager.accessToken())"
        ),
    ),
    "insecure_random": RemediationTemplate(
        category="insecure_random",
        default_title="Predictable Random Number Generator (java.util.Random)",
        default_severity="Medium",
        default_cvss=5.0,
        cwe_id="CWE-338",
        masvs_id="MASVS-CRYPTO-2 / MASTG-TEST-0016",
        summary=(
            "The app references `java.util.Random`, which uses a deterministic linear congruential "
            "generator unsuitable for tokens, nonces, or cryptographic material."
        ),
        why=(
            "Outputs from `java.util.Random` can be predicted after observing a small number of values, "
            "weakening CSRF tokens, OTPs, session IDs, and IVs."
        ),
        steps=[
            "Replace `java.util.Random` with `java.security.SecureRandom` for any security-sensitive randomness.",
            "Do not seed `SecureRandom` with predictable timestamps or constant values.",
        ],
        code_example=(
            "val secureRandom = java.security.SecureRandom()\n"
            "val tokenBytes = ByteArray(32)\n"
            "secureRandom.nextBytes(tokenBytes)"
        ),
    ),
    "sql_injection": RemediationTemplate(
        category="sql_injection",
        default_title="Potential SQLite Query String Concatenation",
        default_severity="High",
        default_cvss=8.1,
        cwe_id="CWE-89",
        masvs_id="MASVS-CODE-4 / MASTG-TEST-0026",
        summary="Raw SQL APIs (`rawQuery` / `execSQL`) appear alongside dynamic input patterns.",
        why=(
            "Untrusted Intent extras, deep links, or ContentProvider arguments concatenated into raw SQL "
            "can read or modify unauthorized local database records."
        ),
        steps=[
            "Use parameterized queries (`selectionArgs`) or Room DAO `@Query` bindings.",
            "Never concatenate user-controlled strings directly into SQL statements.",
        ],
        code_example=(
            "// Safe parameterized query\n"
            "db.rawQuery(\"SELECT id, name FROM notes WHERE owner = ?\", arrayOf(username))"
        ),
    ),
    "insecure_logging": RemediationTemplate(
        category="insecure_logging",
        default_title="Verbose Diagnostic Logging Detected",
        default_severity="Low",
        default_cvss=3.3,
        cwe_id="CWE-532",
        masvs_id="MASVS-STORAGE-2 / MASTG-TEST-0004",
        summary="Debug logging calls (`Log.d` / `Log.v`) may write sensitive state to system logcat.",
        why=(
            "On rooted devices, shared test devices, or crash dumps, verbose logs can inadvertently "
            "expose tokens, PII, or internal API details."
        ),
        steps=[
            "Strip `Log.d` / `Log.v` calls in release builds via ProGuard/R8 `-assumenosideeffects`.",
            "Never log passwords, session tokens, or personally identifiable information.",
        ],
        code_example=(
            "# proguard-rules.pro\n"
            "-assumenosideeffects class android.util.Log {\n"
            "    public static int d(...);\n"
            "    public static int v(...);\n"
            "}"
        ),
    ),
    "general_misconfiguration": RemediationTemplate(
        category="general_misconfiguration",
        default_title="Android Security Configuration Finding",
        default_severity="Medium",
        default_cvss=5.0,
        cwe_id="CWE-16",
        masvs_id="MASVS-CODE-1 / MASTG-TEST-0030",
        summary="Static analysis flagged a configuration or code pattern that warrants security review.",
        why="Security misconfigurations weaken defense-in-depth and widen the application's attack surface.",
        steps=[
            "Review the reported file path and evidence against OWASP MASVS guidelines.",
            "Harden manifest attributes, permissions, or API usage to follow least privilege.",
        ],
        code_example="<!-- Verify configuration follows OWASP MASVS least-privilege defaults -->",
    ),
}


SEVERITY_ORDER = {"Critical": 5, "High": 4, "Medium": 3, "Low": 2, "Info": 1}


def normalize_severity(raw_severity: str | None, cvss: float | None = None) -> tuple[str, float]:
    """Normalize MobSF / tool severity labels into Critical|High|Medium|Low|Info and CVSS score."""
    if cvss is not None:
        score = max(0.0, min(10.0, float(cvss)))
    else:
        score = None

    text = (raw_severity or "").strip().lower()
    mapping = {
        "critical": ("Critical", 9.1),
        "high": ("High", 7.5),
        "warning": ("Medium", 5.3),
        "medium": ("Medium", 5.3),
        "moderate": ("Medium", 5.3),
        "low": ("Low", 3.1),
        "info": ("Info", 0.0),
        "good": ("Info", 0.0),
        "secure": ("Info", 0.0),
    }

    if text in mapping:
        sev, default_score = mapping[text]
        return sev, score if score is not None else default_score

    if score is not None:
        if score >= 9.0:
            return "Critical", score
        if score >= 7.0:
            return "High", score
        if score >= 4.0:
            return "Medium", score
        if score > 0.0:
            return "Low", score
        return "Info", 0.0

    return "Medium", 5.0


def map_text_to_category(title: str, description: str = "") -> str:
    """Infer our canonical finding category from MobSF or rule descriptions."""
    blob = f"{title} {description}".lower()
    if "debuggable" in blob:
        return "debuggable_app"
    if "allowbackup" in blob or "backup" in blob:
        return "allow_backup"
    if "cleartext" in blob or "http://" in blob or "network security" in blob:
        return "cleartext_traffic"
    if "exported" in blob or "activity" in blob and "permission" in blob or "provider" in blob:
        return "exported_component"
    if "webview" in blob or "javascript" in blob or "ssl error" in blob:
        return "insecure_webview"
    if "hardcoded" in blob or "secret" in blob or "api key" in blob or "private key" in blob:
        return "hardcoded_secret"
    if "md5" in blob or "sha-1" in blob or "sha1" in blob:
        return "weak_hash"
    if "ecb" in blob or "des" in blob or "rc4" in blob or "cipher" in blob or "crypto" in blob:
        return "weak_crypto"
    if "random" in blob:
        return "insecure_random"
    if "sql" in blob or "rawquery" in blob or "execsql" in blob:
        return "sql_injection"
    if "log." in blob or "logging" in blob:
        return "insecure_logging"
    return "general_misconfiguration"


def enrich_finding(raw: dict[str, Any]) -> dict[str, Any]:
    """Attach canonical severity, CVSS, CWE, MASVS/MASTG, and remediation advice."""
    category = raw.get("category") or map_text_to_category(
        raw.get("title", ""), raw.get("description", "")
    )
    template = REMEDIATION_CATALOG.get(category, REMEDIATION_CATALOG["general_misconfiguration"])

    severity, cvss = normalize_severity(
        raw.get("severity") or template.default_severity,
        raw.get("cvss_score") if raw.get("cvss_score") is not None else template.default_cvss,
    )

    return {
        "category": template.category,
        "title": raw.get("title") or template.default_title,
        "severity": severity,
        "cvss_score": round(cvss, 1),
        "cwe_id": raw.get("cwe_id") or template.cwe_id,
        "masvs_id": raw.get("masvs_id") or template.masvs_id,
        "file_path": raw.get("file_path"),
        "line_number": raw.get("line_number"),
        "evidence": (raw.get("evidence") or "Pattern detected during static analysis.")[:1500],
        "description": raw.get("description") or template.summary,
        "remediation_summary": template.summary,
        "remediation_why": template.why,
        "remediation_steps": json.dumps(template.steps),
        "code_example": template.code_example,
    }


async def generate_llm_remediation(
    settings: Settings,
    finding_title: str,
    category: str,
    cwe_id: str,
    code_snippet: str,
) -> tuple[bool, str]:
    """Optionally request a contextual fix patch from an OpenAI-compatible LLM endpoint."""
    if not settings.enable_llm_remediation:
        return False, "LLM-assisted remediation is disabled (ENABLE_LLM_REMEDIATION=false). Using rule-based remediation."

    if not settings.llm_api_key.strip():
        return False, "No LLM_API_KEY configured. Using deterministic rule-based remediation only."

    prompt = (
        "You are a mobile application security engineer helping a student patch an authorized practice Android app.\n"
        f"Finding: {finding_title} ({category}, {cwe_id})\n"
        "Provide a concise, defensive code patch and brief explanation.\n\n"
        f"Snippet:\n```\n{code_snippet[:4000]}\n```"
    )

    url = f"{settings.llm_api_base_url.rstrip('/')}/chat/completions"
    headers = {
        "Authorization": f"Bearer {settings.llm_api_key}",
        "Content-Type": "application/json",
    }
    payload = {
        "model": settings.llm_model,
        "messages": [
            {"role": "system", "content": "You provide concise defensive Android security patches."},
            {"role": "user", "content": prompt},
        ],
        "temperature": 0.2,
        "max_tokens": 500,
    }

    try:
        async with httpx.AsyncClient(timeout=20.0) as client:
            resp = await client.post(url, headers=headers, json=payload)
            resp.raise_for_status()
            data = resp.json()
            text = data["choices"][0]["message"]["content"].strip()
            return True, text
    except Exception as exc:
        return False, f"LLM request failed ({type(exc).__name__}); continue using rule-based remediation."
