from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

import httpx

from app.services.remediation import enrich_finding, map_text_to_category, normalize_severity


class MobSFUnavailableError(RuntimeError):
    """Raised when MobSF is unconfigured, unreachable, or returns an error."""

ProgressCallback = Callable[[str, str], Awaitable[None]]


async def check_mobsf_health(mobsf_url: str, api_key: str) -> bool:
    """Return True if MobSF is reachable and responds cleanly."""
    if not mobsf_url or not api_key.strip():
        return False
    url = f"{mobsf_url.rstrip('/')}/api/v1/scans"
    try:
        async with httpx.AsyncClient(timeout=3.0) as client:
            resp = await client.get(url, headers={"Authorization": api_key})
            return resp.status_code == 200
    except Exception:
        return False


def _extract_manifest_findings(report: dict[str, Any]) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    manifest_block = report.get("manifest_analysis") or {}
    items = (
        manifest_block.get("manifest_findings")
        if isinstance(manifest_block, dict)
        else manifest_block
    ) or []

    for item in items:
        if not isinstance(item, dict):
            continue
        title = item.get("title") or item.get("name") or "Manifest Security Finding"
        desc = item.get("description") or ""
        sev, cvss = normalize_severity(item.get("severity"))
        results.append(
            enrich_finding(
                {
                    "category": map_text_to_category(title, desc),
                    "title": title,
                    "severity": sev,
                    "cvss_score": cvss,
                    "file_path": "AndroidManifest.xml",
                    "line_number": None,
                    "evidence": desc or title,
                    "description": desc or title,
                }
            )
        )
    return results


def _extract_code_findings(report: dict[str, Any]) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    code_block = report.get("code_analysis") or {}
    findings_dict = (
        code_block.get("findings") if isinstance(code_block, dict) else {}
    ) or {}

    if not isinstance(findings_dict, dict):
        return results

    for rule_key, details in findings_dict.items():
        if not isinstance(details, dict):
            continue
        meta = details.get("metadata") or {}
        files = details.get("files") or {}
        first_file = next(iter(files.keys()), None) if isinstance(files, dict) else None
        first_lines = files.get(first_file) if first_file and isinstance(files, dict) else None
        line_no = None
        if isinstance(first_lines, str) and first_lines:
            try:
                line_no = int(first_lines.split(",")[0].strip())
            except ValueError:
                line_no = None
        elif isinstance(first_lines, list) and first_lines:
            try:
                line_no = int(first_lines[0])
            except (ValueError, TypeError):
                line_no = None

        desc = meta.get("description") or rule_key
        sev, cvss = normalize_severity(meta.get("severity"), meta.get("cvss"))
        results.append(
            enrich_finding(
                {
                    "category": map_text_to_category(rule_key, desc),
                    "title": rule_key.replace("_", " ").title(),
                    "severity": sev,
                    "cvss_score": cvss,
                    "cwe_id": meta.get("cwe"),
                    "masvs_id": meta.get("masvs"),
                    "file_path": first_file,
                    "line_number": line_no,
                    "evidence": f"Matched rule `{rule_key}` in `{first_file or 'decompiled source'}`",
                    "description": desc,
                }
            )
        )
    return results


def _extract_secret_findings(report: dict[str, Any]) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    secrets = report.get("secrets") or []
    if not isinstance(secrets, list):
        return results

    for entry in secrets[:15]:
        text = str(entry)
        redacted = f"{text[:4]}...{text[-4:]}" if len(text) > 10 else "***REDACTED***"
        results.append(
            enrich_finding(
                {
                    "category": "hardcoded_secret",
                    "title": "Potential Hardcoded Secret Detected by MobSF",
                    "severity": "Critical",
                    "cvss_score": 9.1,
                    "file_path": "classes.dex / resources",
                    "line_number": None,
                    "evidence": f"Redacted candidate secret: {redacted}",
                }
            )
        )
    return results


def normalize_mobsf_report(report: dict[str, Any]) -> tuple[dict[str, str | None], list[dict[str, Any]]]:
    metadata = {
        "package_name": report.get("package_name"),
        "version_name": report.get("version_name"),
    }
    findings: list[dict[str, Any]] = []
    findings.extend(_extract_manifest_findings(report))
    findings.extend(_extract_code_findings(report))
    findings.extend(_extract_secret_findings(report))
    return metadata, findings


async def run_mobsf_scan(
    apk_path: Path,
    filename: str,
    mobsf_url: str,
    api_key: str,
    timeout_seconds: int = 180,
    on_progress: ProgressCallback | None = None,
) -> tuple[str, dict[str, str | None], list[dict[str, Any]]]:
    """
    Upload an APK to MobSF (/api/v1/upload), run static scan (/api/v1/scan),
    and return (mobsf_hash, metadata, normalized_findings).
    """
    if not mobsf_url or not api_key.strip():
        raise MobSFUnavailableError("MobSF URL or API key not configured.")

    base = mobsf_url.rstrip("/")
    headers = {"Authorization": api_key}

    try:
        async with httpx.AsyncClient(timeout=float(timeout_seconds)) as client:
            apk_bytes = apk_path.read_bytes()
            if on_progress is not None:
                await on_progress("mobsf_uploading", "Uploading APK to MobSF…")
            upload_resp = await client.post(
                f"{base}/api/v1/upload",
                headers=headers,
                files={"file": (filename, apk_bytes, "application/vnd.android.package-archive")},
            )
            upload_resp.raise_for_status()
            upload_data = upload_resp.json()
            mobsf_hash = upload_data.get("hash")
            if not mobsf_hash:
                raise MobSFUnavailableError("MobSF upload response missing hash.")

            if on_progress is not None:
                await on_progress(
                    "mobsf_analyzing",
                    "MobSF accepted the APK; static analysis is running.",
                )
            scan_resp = await client.post(
                f"{base}/api/v1/scan",
                headers=headers,
                data={"hash": mobsf_hash},
            )
            scan_resp.raise_for_status()
            report = scan_resp.json()

            if "manifest_analysis" not in report and "code_analysis" not in report:
                if on_progress is not None:
                    await on_progress(
                        "mobsf_report",
                        "MobSF scan finished; retrieving the security report.",
                    )
                rep_resp = await client.post(
                    f"{base}/api/v1/report_json",
                    headers=headers,
                    data={"hash": mobsf_hash},
                )
                rep_resp.raise_for_status()
                report = rep_resp.json()

            metadata, findings = normalize_mobsf_report(report)
            return mobsf_hash, metadata, findings
    except MobSFUnavailableError:
        raise
    except Exception as exc:
        raise MobSFUnavailableError(f"MobSF static analysis unavailable: {exc}") from exc
