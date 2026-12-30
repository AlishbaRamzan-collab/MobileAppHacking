import re
import shutil
import struct
import xml.etree.ElementTree as ET
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from app.services.remediation import enrich_finding

ANDROID_NS = "{http://schemas.android.com/apk/res/android}"

# Compiled secret & vulnerability patterns for static scanning
SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("AWS Access Key ID", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("Google API Key", re.compile(r"AIza[0-9A-Za-z\-_]{35}")),
    ("Private Key PEM Header", re.compile(r"-----BEGIN (?:RSA |EC |DSA )?PRIVATE KEY-----")),
    (
        "Hardcoded API/Auth Secret",
        re.compile(
            r"(?i)(?:api[_-]?key|secret[_-]?key|auth[_-]?token|client[_-]?secret|password)"
            r"\s*[:=]\s*[\"']([A-Za-z0-9_\-./+=]{12,80})[\"']"
        ),
    ),
]

CLEARTEXT_URL_PATTERN = re.compile(r"http://[A-Za-z0-9.\-]+(?::\d+)?(?:/[^\s\"'<>]*)?")
BENIGN_HTTP_DOMAINS = (
    "http://schemas.android.com/",
    "http://www.w3.org/",
    "http://xml.org/",
    "http://ns.adobe.com/",
    "http://localhost",
    "http://127.0.0.1",
)

DEX_RULE_CHECKS: list[tuple[str, str, re.Pattern[str], str]] = [
    (
        "weak_crypto",
        "Weak Symmetric Cipher Reference (DES / RC4 / AES-ECB)",
        re.compile(r"\b(?:DES/ECB|DESede|AES/ECB|RC4|ARCFOUR)\b|Cipher\.getInstance\([\"']DES[\"']"),
        "Found weak cipher transformation string in bytecode/strings",
    ),
    (
        "weak_hash",
        "Deprecated Hash Algorithm Reference (MD5 / SHA-1)",
        re.compile(r"MessageDigest\.getInstance\([\"'](?:MD5|SHA-1|SHA1)[\"']\)|\bMD5\b(?=.*MessageDigest)"),
        "Found MD5 or SHA-1 digest pattern",
    ),
    (
        "insecure_webview",
        "Permissive WebView JavaScript or File Access API",
        re.compile(
            r"\b(?:setJavaScriptEnabled|addJavascriptInterface|setAllowUniversalAccessFromFileURLs|"
            r"setAllowFileAccessFromFileURLs)\b"
        ),
        "Found WebView API requiring origin & file-access hardening",
    ),
    (
        "insecure_random",
        "Non-Cryptographic PRNG (java.util.Random)",
        re.compile(r"java/util/Random|java\.util\.Random"),
        "Found java.util.Random usage; verify not used for tokens or crypto",
    ),
    (
        "sql_injection",
        "Raw SQLite Execution API Detected",
        re.compile(r"\b(?:rawQuery|execSQL)\b"),
        "Found raw SQLite API; verify parameterized selectionArgs are used",
    ),
    (
        "insecure_logging",
        "Android Diagnostic Logging API Usage",
        re.compile(r"android/util/Log;->[dv]\b|Log\.[dv]\("),
        "Found debug/verbose Android Log call",
    ),
]


@dataclass
class ParsedManifest:
    package_name: str | None
    version_name: str | None
    xml_lines: list[str]
    root: ET.Element | None


def _redact_secret(text: str) -> str:
    """Redact potential secret values so we never display full credentials."""
    if len(text) <= 10:
        return "***REDACTED***"
    return f"{text[:4]}...{text[-4:]}"


def _read_utf16_str(buf: bytes, offset: int) -> str:
    if offset + 2 > len(buf):
        return ""
    u16len = struct.unpack_from("<H", buf, offset)[0]
    pos = offset + 2
    if u16len & 0x8000:
        if pos + 2 > len(buf):
            return ""
        u16len = ((u16len & 0x7FFF) << 16) | struct.unpack_from("<H", buf, pos)[0]
        pos += 2
    raw = buf[pos : pos + u16len * 2]
    return raw.decode("utf-16le", errors="replace")


def _read_utf8_str(buf: bytes, offset: int) -> str:
    if offset >= len(buf):
        return ""
    pos = offset
    # Skip char length (1 or 2 bytes) and byte length (1 or 2 bytes)
    for _ in range(2):
        if pos >= len(buf):
            return ""
        b = buf[pos]
        pos += 2 if (b & 0x80) else 1
    byte_len_start = offset + (2 if (buf[offset] & 0x80) else 1)
    b1 = buf[byte_len_start]
    if b1 & 0x80:
        byte_len = ((b1 & 0x7F) << 8) | buf[byte_len_start + 1]
    else:
        byte_len = b1
    raw = buf[pos : pos + byte_len]
    return raw.decode("utf-8", errors="replace")


def decode_axml_to_xml_string(data: bytes) -> str:
    """
    Decode Android binary AXML (AndroidManifest.xml) into readable UTF-8 XML text
    without executing anything or requiring external binaries.
    """
    if data.lstrip().startswith(b"<"):
        return data.decode("utf-8", errors="replace")

    if len(data) < 8:
        raise ValueError("AXML buffer too short")

    res_type, header_size, total_size = struct.unpack_from("<HHI", data, 0)
    if res_type != 0x0003:
        raise ValueError(f"Unexpected AXML root chunk type: {hex(res_type)}")

    strings: list[str] = []
    pos = header_size
    lines: list[str] = ['<?xml version="1.0" encoding="utf-8"?>']
    indent = 0
    ns_prefixes: dict[str, str] = {}

    while pos + 8 <= min(len(data), total_size):
        chunk_type, chunk_hdr_size, chunk_size = struct.unpack_from("<HHI", data, pos)
        if chunk_size < 8 or pos + chunk_size > len(data):
            break

        if chunk_type == 0x0001:  # RES_STRING_POOL_TYPE
            str_count, _style_count, flags, str_start, _style_start = struct.unpack_from("<IIIII", data, pos + 8)
            is_utf8 = bool(flags & (1 << 8))
            offsets_start = pos + chunk_hdr_size
            pool_base = pos + str_start
            for i in range(str_count):
                off_pos = offsets_start + i * 4
                if off_pos + 4 > pos + chunk_size:
                    break
                str_off = struct.unpack_from("<I", data, off_pos)[0]
                abs_off = pool_base + str_off
                s = _read_utf8_str(data, abs_off) if is_utf8 else _read_utf16_str(data, abs_off)
                strings.append(s)

        elif chunk_type == 0x0100:  # RES_XML_START_NAMESPACE_TYPE
            prefix_idx, uri_idx = struct.unpack_from("<II", data, pos + 16)
            if uri_idx < len(strings) and prefix_idx < len(strings):
                ns_prefixes[strings[uri_idx]] = strings[prefix_idx]

        elif chunk_type == 0x0102:  # RES_XML_START_ELEMENT_TYPE
            if pos + 36 <= pos + chunk_size:
                _line_no, _comment, ns_idx, name_idx, attr_start, attr_size, attr_count = struct.unpack_from(
                    "<IIIIHHH", data, pos + 8
                )
                tag_name = strings[name_idx] if name_idx < len(strings) else "unknown"
                attrs: list[str] = []
                if indent == 0:
                    for uri, pref in ns_prefixes.items():
                        attrs.append(f'xmlns:{pref}="{uri}"')
                    if "http://schemas.android.com/apk/res/android" not in ns_prefixes:
                        attrs.append('xmlns:android="http://schemas.android.com/apk/res/android"')

                attr_base = pos + 16 + attr_start
                for i in range(attr_count):
                    a_pos = attr_base + i * attr_size
                    if a_pos + 20 > pos + chunk_size:
                        break
                    a_ns, a_name, a_raw_val, a_typed_size, _res0, a_data_type, a_data = struct.unpack_from(
                        "<IIIHBBI", data, a_pos
                    )
                    attr_name = strings[a_name] if a_name < len(strings) else f"attr_{a_name}"
                    if a_ns != 0xFFFFFFFF and a_ns < len(strings):
                        pref = ns_prefixes.get(strings[a_ns], "android")
                        attr_name = f"{pref}:{attr_name}"

                    if a_raw_val != 0xFFFFFFFF and a_raw_val < len(strings):
                        val = strings[a_raw_val]
                    elif a_data_type == 0x03 and a_data < len(strings):  # TYPE_STRING
                        val = strings[a_data]
                    elif a_data_type == 0x12:  # TYPE_INT_BOOLEAN
                        val = "true" if a_data != 0 else "false"
                    elif a_data_type in (0x10, 0x11):  # INT_DEC / INT_HEX
                        val = str(a_data)
                    elif a_data_type == 0x01:  # TYPE_REFERENCE
                        val = f"@0x{a_data:08x}"
                    else:
                        val = str(a_data)

                    escaped = (
                        val.replace("&", "&amp;")
                        .replace('"', "&quot;")
                        .replace("<", "&lt;")
                        .replace(">", "&gt;")
                    )
                    attrs.append(f'{attr_name}="{escaped}"')

                pad = "  " * indent
                attr_str = (" " + " ".join(attrs)) if attrs else ""
                lines.append(f"{pad}<{tag_name}{attr_str}>")
                indent += 1

        elif chunk_type == 0x0103:  # RES_XML_END_ELEMENT_TYPE
            if pos + 24 <= pos + chunk_size:
                _line_no, _comment, _ns_idx, name_idx = struct.unpack_from("<IIII", data, pos + 8)
                tag_name = strings[name_idx] if name_idx < len(strings) else "unknown"
                indent = max(0, indent - 1)
                lines.append(f"{'  ' * indent}</{tag_name}>")

        pos += chunk_size

    return "\n".join(lines)


def parse_manifest_bytes(raw_bytes: bytes) -> ParsedManifest:
    xml_text = decode_axml_to_xml_string(raw_bytes)
    xml_lines = xml_text.splitlines()
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        root = None

    package_name = root.attrib.get("package") if root is not None else None
    version_name = root.attrib.get(f"{ANDROID_NS}versionName") if root is not None else None
    return ParsedManifest(
        package_name=package_name,
        version_name=version_name,
        xml_lines=xml_lines,
        root=root,
    )


def _find_line(lines: list[str], needle: str) -> int | None:
    for idx, line in enumerate(lines, start=1):
        if needle in line:
            return idx
    return None


def _analyze_manifest(manifest: ParsedManifest) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    if manifest.root is None:
        return findings

    app = manifest.root.find("application")
    if app is not None:
        if app.attrib.get(f"{ANDROID_NS}debuggable") == "true":
            findings.append(
                {
                    "category": "debuggable_app",
                    "title": 'Application Built With android:debuggable="true"',
                    "severity": "High",
                    "cvss_score": 7.8,
                    "file_path": "AndroidManifest.xml",
                    "line_number": _find_line(manifest.xml_lines, "debuggable"),
                    "evidence": '<application ... android:debuggable="true">',
                }
            )

        if app.attrib.get(f"{ANDROID_NS}allowBackup") == "true":
            findings.append(
                {
                    "category": "allow_backup",
                    "title": 'Application Backup Enabled (android:allowBackup="true")',
                    "severity": "Medium",
                    "cvss_score": 5.5,
                    "file_path": "AndroidManifest.xml",
                    "line_number": _find_line(manifest.xml_lines, "allowBackup"),
                    "evidence": '<application ... android:allowBackup="true">',
                }
            )

        if app.attrib.get(f"{ANDROID_NS}usesCleartextTraffic") == "true":
            findings.append(
                {
                    "category": "cleartext_traffic",
                    "title": 'Cleartext Traffic Explicitly Allowed (android:usesCleartextTraffic="true")',
                    "severity": "High",
                    "cvss_score": 7.4,
                    "file_path": "AndroidManifest.xml",
                    "line_number": _find_line(manifest.xml_lines, "usesCleartextTraffic"),
                    "evidence": '<application ... android:usesCleartextTraffic="true">',
                }
            )

        # Exported component checks
        for comp_tag in ("activity", "service", "receiver", "provider"):
            for comp in app.findall(comp_tag):
                comp_name = comp.attrib.get(f"{ANDROID_NS}name", f"unnamed_{comp_tag}")
                exported = comp.attrib.get(f"{ANDROID_NS}exported")
                has_intent_filter = comp.find("intent-filter") is not None
                is_launcher = any(
                    cat.attrib.get(f"{ANDROID_NS}name") == "android.intent.category.LAUNCHER"
                    for flt in comp.findall("intent-filter")
                    for cat in flt.findall("category")
                )
                has_permission = any(
                    comp.attrib.get(f"{ANDROID_NS}{p}")
                    for p in ("permission", "readPermission", "writePermission")
                )

                implicitly_exported = exported is None and has_intent_filter
                if (exported == "true" or implicitly_exported) and not is_launcher and not has_permission:
                    findings.append(
                        {
                            "category": "exported_component",
                            "title": f"Exported {comp_tag.capitalize()} Without Permission: {comp_name}",
                            "severity": "High",
                            "cvss_score": 7.5,
                            "file_path": "AndroidManifest.xml",
                            "line_number": _find_line(manifest.xml_lines, comp_name),
                            "evidence": (
                                f'<{comp_tag} android:name="{comp_name}" '
                                f'android:exported="{exported or "implicit (intent-filter)"}" /> (no permission attribute)'
                            ),
                        }
                    )

    return findings


def _scan_text_content(
    name: str,
    text_blob: str,
    is_binary: bool,
    seen_keys: set[tuple[str, str]],
) -> list[dict[str, Any]]:
    """Scan decoded text content (from APK entry or direct source/config file) for static flaws."""
    findings: list[dict[str, Any]] = []
    lines = text_blob.splitlines()
    lower = name.lower()

    # Check network_security_config.xml cleartext flag
    if "network_security_config" in lower and 'cleartextTrafficPermitted="true"' in text_blob:
        line_no = _find_line(lines, "cleartextTrafficPermitted")
        findings.append(
            {
                "category": "cleartext_traffic",
                "title": "Network Security Config Permits Cleartext Traffic",
                "severity": "High",
                "cvss_score": 7.4,
                "file_path": name,
                "line_number": line_no,
                "evidence": 'cleartextTrafficPermitted="true"',
            }
        )

    # Check Gradle build config debuggable setting
    if lower.endswith(("build.gradle", "build.gradle.kts")):
        for idx, line in enumerate(lines, start=1):
            if re.search(r"(?:isDebuggable\s*=\s*true|debuggable\s*(?:=|\s)\s*true)", line):
                findings.append(
                    {
                        "category": "debuggable_app",
                        "title": "Gradle Build Enables Debuggable Mode",
                        "severity": "High",
                        "cvss_score": 7.8,
                        "file_path": name,
                        "line_number": idx,
                        "evidence": line.strip()[:160],
                    }
                )
                break

    # Check secrets
    for label, pattern in SECRET_PATTERNS:
        for idx, line in enumerate(lines, start=1):
            match = pattern.search(line)
            if match:
                matched_val = match.group(1) if match.lastindex else match.group(0)
                dedup = ("hardcoded_secret", f"{name}:{label}")
                if dedup in seen_keys:
                    continue
                seen_keys.add(dedup)
                findings.append(
                    {
                        "category": "hardcoded_secret",
                        "title": f"Potential {label} Embedded in Code/Config",
                        "severity": "Critical",
                        "cvss_score": 9.1,
                        "file_path": name,
                        "line_number": None if is_binary else idx,
                        "evidence": f"{label} pattern detected: {_redact_secret(matched_val)}",
                    }
                )
                break

    # Check cleartext URLs in DEX/source/text
    for idx, line in enumerate(lines, start=1):
        for url_match in CLEARTEXT_URL_PATTERN.findall(line):
            if any(url_match.startswith(prefix) for prefix in BENIGN_HTTP_DOMAINS):
                continue
            dedup = ("cleartext_traffic", f"{name}:{url_match[:40]}")
            if dedup in seen_keys:
                continue
            seen_keys.add(dedup)
            findings.append(
                {
                    "category": "cleartext_traffic",
                    "title": "Hardcoded Cleartext HTTP Endpoint",
                    "severity": "Medium",
                    "cvss_score": 5.9,
                    "file_path": name,
                    "line_number": None if is_binary else idx,
                    "evidence": f"Cleartext endpoint reference: {url_match[:120]}",
                }
            )
            break

    # Check DEX/code security patterns
    for category, title, pattern, hint in DEX_RULE_CHECKS:
        for idx, line in enumerate(lines, start=1):
            match = pattern.search(line)
            if match:
                dedup = (category, name)
                if dedup in seen_keys:
                    continue
                seen_keys.add(dedup)
                findings.append(
                    {
                        "category": category,
                        "title": title,
                        "file_path": name,
                        "line_number": None if is_binary else idx,
                        "evidence": f"{hint}: `{match.group(0)[:100]}`",
                    }
                )
                break

    return findings


def _scan_text_entries(zf: zipfile.ZipFile) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str]] = set()

    for info in zf.infolist():
        name = info.filename
        lower = name.lower()
        if info.file_size > 15 * 1024 * 1024:
            continue
        is_dex = lower.endswith(".dex")
        is_text = lower.endswith((".xml", ".json", ".properties", ".txt", ".js", ".html", ".cfg"))
        if not (is_dex or is_text):
            continue

        raw = zf.read(info)
        if is_dex or raw.lstrip().startswith(b"\x03\x00"):
            text_blob = "\n".join(
                m.decode("ascii", errors="ignore") for m in re.findall(rb"[ -~]{6,}", raw)
            )
        else:
            text_blob = raw.decode("utf-8", errors="ignore")

        findings.extend(_scan_text_content(name, text_blob, is_binary=is_dex, seen_keys=seen_keys))

    return findings


def available_external_tools() -> list[str]:
    """Detect optional external static tools if installed (never required)."""
    return [tool for tool in ("apktool", "jadx", "androguard") if shutil.which(tool)]


def analyze_apk_fallback(apk_path: Path) -> tuple[dict[str, str | None], list[dict[str, Any]]]:
    """
    Built-in pure-Python static APK analyzer.
    Reads ZIP contents directly without executing the APK.
    """
    metadata: dict[str, str | None] = {"package_name": None, "version_name": None}
    raw_findings: list[dict[str, Any]] = []

    with zipfile.ZipFile(apk_path, "r") as zf:
        manifest_bytes = zf.read("AndroidManifest.xml")
        parsed = parse_manifest_bytes(manifest_bytes)
        metadata["package_name"] = parsed.package_name
        metadata["version_name"] = parsed.version_name

        raw_findings.extend(_analyze_manifest(parsed))
        raw_findings.extend(_scan_text_entries(zf))

    enriched = [enrich_finding(item) for item in raw_findings]
    return metadata, enriched


def analyze_source_files(
    source_files: list[tuple[str, str]],
) -> tuple[dict[str, str | None], list[dict[str, Any]]]:
    """
    Static analyzer for users who do not have a compiled APK yet.
    Inspects AndroidManifest.xml, network_security_config.xml, Gradle configs, and Kotlin/Java code.
    """
    metadata: dict[str, str | None] = {"package_name": None, "version_name": None}
    raw_findings: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str]] = set()

    for filename, content in source_files:
        norm = filename.replace("\\", "/").lstrip("./")
        if norm.lower().endswith("androidmanifest.xml"):
            parsed = parse_manifest_bytes(content.encode("utf-8", errors="replace"))
            metadata["package_name"] = metadata["package_name"] or parsed.package_name
            metadata["version_name"] = metadata["version_name"] or parsed.version_name
            raw_findings.extend(_analyze_manifest(parsed))
        raw_findings.extend(_scan_text_content(norm, content, is_binary=False, seen_keys=seen_keys))

    enriched = [enrich_finding(item) for item in raw_findings]
    return metadata, enriched
