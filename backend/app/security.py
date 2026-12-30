import hashlib
import io
import os
import re
import uuid
import zipfile
from typing import BinaryIO
from pathlib import Path

CONFIRMATION_STATEMENT = (
    "I own this APK or have explicit written permission to test it. "
    "This APK is a practice target, not a third-party production app."
)

APK_MAGIC = b"PK\x03\x04"
MAX_ZIP_ENTRIES = 20_000


class UploadValidationError(ValueError):
    """Raised when an uploaded APK fails security or structural validation."""

    def __init__(
        self,
        message: str,
        sha256_hash: str | None = None,
        file_size_bytes: int | None = None,
    ) -> None:
        super().__init__(message)
        self.sha256_hash = sha256_hash
        self.file_size_bytes = file_size_bytes


def sanitize_filename(filename: str, required_ext: str = ".apk") -> str:
    """Strip path components and unsafe characters while preserving a safe filename."""
    if not filename or not filename.strip():
        raise UploadValidationError("Filename cannot be empty.")

    # Reject explicit traversal patterns early
    normalized = filename.replace("\\", "/")
    if ".." in normalized.split("/"):
        raise UploadValidationError("Invalid filename: path traversal detected.")

    base = Path(normalized).name
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", base).strip("._")
    if not cleaned:
        raise UploadValidationError("Filename contains no valid characters.")

    if required_ext and not cleaned.lower().endswith(required_ext):
        raise UploadValidationError(f"Only {required_ext} files are accepted.")

    if len(cleaned) > 120:
        stem = cleaned[:110]
        cleaned = f"{stem}{required_ext}" if required_ext and not stem.endswith(required_ext) else stem
    return cleaned


def quarantine_source_bundle(
    payload_bytes: bytes,
    label_filename: str,
    quarantine_dir: str | Path,
) -> tuple[str, Path, str]:
    """Safely store a JSON bundle of Android source/manifest text for no-APK static scanning."""
    sanitized = sanitize_filename(label_filename, required_ext="")
    q_dir = Path(quarantine_dir).resolve()
    q_dir.mkdir(parents=True, exist_ok=True)

    unique_name = f"{uuid.uuid4().hex}_{sanitized}.source.json"
    dest = (q_dir / unique_name).resolve()
    if q_dir not in dest.parents:
        raise UploadValidationError("Quarantine path resolution failed safety check.")

    dest.write_bytes(payload_bytes)
    try:
        os.chmod(dest, 0o400)
    except OSError:
        pass
    return sanitized, dest, compute_sha256(payload_bytes)


def compute_sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def validate_apk_bytes(
    data: bytes,
    max_size_bytes: int,
    max_uncompressed_bytes: int,
) -> None:
    """Validate APK size, ZIP header, zip-bomb bounds, and AndroidManifest.xml presence."""
    if not data:
        raise UploadValidationError("Uploaded file is empty.")

    if len(data) > max_size_bytes:
        limit_mb = max_size_bytes // (1024 * 1024)
        raise UploadValidationError(f"APK exceeds maximum allowed size of {limit_mb} MB.")

    if not data.startswith(APK_MAGIC):
        raise UploadValidationError("Invalid APK file: missing ZIP/APK magic header.")

    try:
        with zipfile.ZipFile(io.BytesIO(data), "r") as zf:
            _validate_apk_archive(zf, max_uncompressed_bytes)
    except zipfile.BadZipFile as exc:
        raise UploadValidationError("Corrupted or invalid APK archive.") from exc


def _validate_apk_archive(zf: zipfile.ZipFile, max_uncompressed_bytes: int) -> None:
    infos = zf.infolist()
    if len(infos) > MAX_ZIP_ENTRIES:
        raise UploadValidationError("APK contains too many archive entries.")

    total_uncompressed = 0
    has_manifest = False
    for info in infos:
        entry_name = info.filename.replace("\\", "/")
        if entry_name.startswith("/") or ".." in entry_name.split("/"):
            raise UploadValidationError("APK archive contains unsafe entry paths.")

        total_uncompressed += max(0, info.file_size)
        if total_uncompressed > max_uncompressed_bytes:
            raise UploadValidationError("APK uncompressed size exceeds safety threshold.")

        if entry_name == "AndroidManifest.xml":
            has_manifest = True
            if info.file_size > 2 * 1024 * 1024:
                raise UploadValidationError("APK AndroidManifest.xml exceeds the 2 MB safety limit.")

    if not has_manifest:
        raise UploadValidationError("Invalid APK: AndroidManifest.xml not found in archive.")


def _validate_apk_file(apk_path: Path, max_uncompressed_bytes: int) -> None:
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            _validate_apk_archive(zf, max_uncompressed_bytes)
    except zipfile.BadZipFile as exc:
        raise UploadValidationError("Corrupted or invalid APK archive.") from exc


def quarantine_apk_stream(
    source: BinaryIO,
    original_filename: str,
    quarantine_dir: str | Path,
    max_size_bytes: int,
    max_uncompressed_bytes: int,
) -> tuple[str, Path, str, int]:
    """Copy an upload to quarantine in bounded chunks, then validate it on disk."""
    sanitized = sanitize_filename(original_filename)
    q_dir = Path(quarantine_dir).resolve()
    q_dir.mkdir(parents=True, exist_ok=True)

    unique_name = f"{uuid.uuid4().hex}_{sanitized}"
    dest = (q_dir / unique_name).resolve()
    if q_dir not in dest.parents:
        raise UploadValidationError("Quarantine path resolution failed safety check.")

    digest = hashlib.sha256()
    total_bytes = 0
    oversized = False
    source.seek(0)
    try:
        with dest.open("xb") as output:
            while True:
                chunk = source.read(1024 * 1024)
                if not chunk:
                    break
                digest.update(chunk)
                chunk_size = len(chunk)
                remaining = max_size_bytes - total_bytes
                if remaining > 0:
                    output.write(chunk[:remaining])
                total_bytes += chunk_size
                if total_bytes > max_size_bytes:
                    oversized = True

        sha256_hash = digest.hexdigest()
        if oversized:
            raise UploadValidationError(
                f"APK exceeds maximum allowed size of {max_size_bytes // (1024 * 1024)} MB.",
                sha256_hash=sha256_hash,
                file_size_bytes=total_bytes,
            )

        try:
            _validate_apk_file(dest, max_uncompressed_bytes)
        except UploadValidationError as exc:
            raise UploadValidationError(
                str(exc),
                sha256_hash=sha256_hash,
                file_size_bytes=total_bytes,
            ) from exc

        try:
            os.chmod(dest, 0o400)
        except OSError:
            pass
        return sanitized, dest, sha256_hash, total_bytes
    except Exception:
        dest.unlink(missing_ok=True)
        raise
    finally:
        source.seek(0)


def quarantine_apk(
    data: bytes,
    original_filename: str,
    quarantine_dir: str | Path,
    max_size_bytes: int,
    max_uncompressed_bytes: int,
) -> tuple[str, Path, str]:
    """Validate and safely store an APK inside the non-executable quarantine directory."""
    sanitized = sanitize_filename(original_filename)
    validate_apk_bytes(data, max_size_bytes=max_size_bytes, max_uncompressed_bytes=max_uncompressed_bytes)

    q_dir = Path(quarantine_dir).resolve()
    q_dir.mkdir(parents=True, exist_ok=True)

    unique_name = f"{uuid.uuid4().hex}_{sanitized}"
    dest = (q_dir / unique_name).resolve()

    # Defense-in-depth: confirm destination remains inside quarantine directory
    if q_dir not in dest.parents:
        raise UploadValidationError("Quarantine path resolution failed safety check.")

    dest.write_bytes(data)
    try:
        os.chmod(dest, 0o400)
    except OSError:
        pass

    sha256_hash = compute_sha256(data)
    return sanitized, dest, sha256_hash
