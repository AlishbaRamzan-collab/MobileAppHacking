import io
import struct
import zipfile


def build_minimal_axml_manifest() -> bytes:
    """
    Build a valid binary Android AXML AndroidManifest.xml buffer for the
    built-in deliberately vulnerable academic practice target.
    """
    strings = [
        "http://schemas.android.com/apk/res/android",  # 0
        "android",                                     # 1
        "manifest",                                    # 2
        "package",                                     # 3
        "edu.course.practice.vulnapp",                 # 4
        "versionName",                                 # 5
        "1.0-practice",                                # 6
        "application",                                 # 7
        "debuggable",                                  # 8
        "allowBackup",                                 # 9
        "usesCleartextTraffic",                        # 10
        "activity",                                    # 11
        "name",                                        # 12
        ".UnprotectedAdminActivity",                   # 13
        "exported",                                    # 14
    ]

    encoded_strs = bytearray()
    offsets: list[int] = []
    for s in strings:
        offsets.append(len(encoded_strs))
        raw = s.encode("utf-16le")
        encoded_strs += struct.pack("<H", len(s)) + raw + b"\x00\x00"
    while len(encoded_strs) % 4 != 0:
        encoded_strs += b"\x00"

    sp_header_size = 28
    str_start = sp_header_size + len(offsets) * 4
    sp_total_size = str_start + len(encoded_strs)
    string_pool = bytearray()
    string_pool += struct.pack("<HHI", 0x0001, sp_header_size, sp_total_size)
    string_pool += struct.pack("<IIIII", len(strings), 0, 0, str_start, 0)
    for off in offsets:
        string_pool += struct.pack("<I", off)
    string_pool += encoded_strs

    def start_ns(prefix_idx: int, uri_idx: int) -> bytes:
        return struct.pack("<HHIIIII", 0x0100, 16, 24, 1, 0xFFFFFFFF, prefix_idx, uri_idx)

    def end_ns(prefix_idx: int, uri_idx: int) -> bytes:
        return struct.pack("<HHIIIII", 0x0101, 16, 24, 1, 0xFFFFFFFF, prefix_idx, uri_idx)

    def attr_str(ns_idx: int, name_idx: int, val_idx: int) -> bytes:
        return struct.pack("<IIIHBBI", ns_idx, name_idx, val_idx, 8, 0, 0x03, val_idx)

    def attr_bool(ns_idx: int, name_idx: int, flag: bool) -> bytes:
        return struct.pack("<IIIHBBI", ns_idx, name_idx, 0xFFFFFFFF, 8, 0, 0x12, 1 if flag else 0)

    def start_elem(name_idx: int, attrs: list[bytes]) -> bytes:
        body = struct.pack("<IIIIHHH", 1, 0xFFFFFFFF, 0xFFFFFFFF, name_idx, 20, 20, len(attrs))
        body += struct.pack("<HHH", 0, 0, 0)
        for a in attrs:
            body += a
        return struct.pack("<HHI", 0x0102, 16, 8 + len(body)) + body

    def end_elem(name_idx: int) -> bytes:
        return struct.pack("<HHIIIII", 0x0103, 16, 24, 1, 0xFFFFFFFF, 0xFFFFFFFF, name_idx)

    chunks = bytearray()
    chunks += string_pool
    chunks += start_ns(1, 0)
    chunks += start_elem(2, [attr_str(0xFFFFFFFF, 3, 4), attr_str(0, 5, 6)])
    chunks += start_elem(7, [attr_bool(0, 8, True), attr_bool(0, 9, True), attr_bool(0, 10, True)])
    chunks += start_elem(11, [attr_str(0, 12, 13), attr_bool(0, 14, True)])
    chunks += end_elem(11)
    chunks += end_elem(7)
    chunks += end_elem(2)
    chunks += end_ns(1, 0)

    total_len = 8 + len(chunks)
    return struct.pack("<HHI", 0x0003, 8, total_len) + chunks


def build_practice_apk_bytes() -> bytes:
    """Create a synthetic practice APK ZIP archive for academic demo and testing."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("AndroidManifest.xml", build_minimal_axml_manifest())
        zf.writestr(
            "classes.dex",
            (
                b"dex\n035\x00"
                b"Cipher.getInstance(\"DES\")\x00"
                b"MessageDigest.getInstance(\"MD5\")\x00"
                b"setJavaScriptEnabled\x00"
                b"http://practice-target.local/api/login\x00"
                b"java/util/Random\x00"
                b"rawQuery\x00"
            ),
        )
        zf.writestr(
            "res/xml/network_security_config.xml",
            '<?xml version="1.0" encoding="utf-8"?>\n'
            "<network-security-config>\n"
            '  <base-config cleartextTrafficPermitted="true" />\n'
            "</network-security-config>\n",
        )
        zf.writestr(
            "assets/practice_config.properties",
            'api_key="PRACTICE_DEMO_TOKEN_1234567890"\n',
        )
    return buf.getvalue()
