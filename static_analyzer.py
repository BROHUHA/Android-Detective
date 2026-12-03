import hashlib
import re
import struct
import zipfile

# Categorized suspicious Android API / string signatures
SUSPICIOUS_API_PATTERNS = [
    {
        "id": "sms_send",
        "label": "SMS Sending / Interception",
        "severity": "high",
        "patterns": ("SmsManager", "sendTextMessage", "sendMultipartTextMessage", "pdus"),
    },
    {
        "id": "dynamic_load",
        "label": "Dynamic Code Loading",
        "severity": "high",
        "patterns": ("DexClassLoader", "PathClassLoader", "InMemoryDexClassLoader", "loadDex"),
    },
    {
        "id": "shell_exec",
        "label": "Shell / Root Command Execution",
        "severity": "high",
        "patterns": ("Runtime;->exec", "ProcessBuilder", "/system/bin/su", "/system/xbin/su"),
    },
    {
        "id": "device_id",
        "label": "Device / SIM Fingerprinting",
        "severity": "medium",
        "patterns": ("getDeviceId", "getSubscriberId", "getSimSerialNumber", "getImei"),
    },
    {
        "id": "reflection",
        "label": "Java Reflection / Obfuscation",
        "severity": "medium",
        "patterns": ("Ljava/lang/reflect/Method;", "getDeclaredMethod", "forName"),
    },
    {
        "id": "crypto",
        "label": "Cryptographic Operations",
        "severity": "low",
        "patterns": ("Ljavax/crypto/Cipher;", "SecretKeySpec", "AES/CBC", "AES/ECB"),
    },
    {
        "id": "surveillance",
        "label": "Audio / Screen / Accessibility Abuse",
        "severity": "medium",
        "patterns": ("MediaRecorder", "AudioRecord", "AccessibilityService", "MediaProjection"),
    },
]

URL_RE = re.compile(r"https?://[a-zA-Z0-9._~:/?#\[\]@!$&'()*+,;=%-]{4,200}")
IP_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")

IGNORED_URL_PREFIXES = (
    "http://schemas.android.com/",
    "https://schemas.android.com/",
    "http://www.w3.org/",
    "https://www.w3.org/",
    "http://xmlpull.org/",
    "http://ns.adobe.com/",
)

IGNORED_IPS = {"0.0.0.0", "127.0.0.1", "255.255.255.255"}


def _read_uleb128(data: bytes, offset: int) -> tuple[int, int]:
    result = 0
    shift = 0
    while offset < len(data):
        byte = data[offset]
        offset += 1
        result |= (byte & 0x7F) << shift
        if (byte & 0x80) == 0:
            break
        shift += 7
    return result, offset


def extract_dex_strings(dex_bytes: bytes, max_strings: int = 50000) -> list[str]:
    """Extract strings from a Dalvik .dex string_ids table."""
    if len(dex_bytes) < 112 or not dex_bytes.startswith(b"dex\n"):
        return []

    string_ids_size, string_ids_off = struct.unpack_from("<II", dex_bytes, 56)
    count = min(string_ids_size, max_strings)
    if string_ids_off + count * 4 > len(dex_bytes):
        return []

    strings: list[str] = []
    for i in range(count):
        str_data_off = struct.unpack_from("<I", dex_bytes, string_ids_off + i * 4)[0]
        if str_data_off >= len(dex_bytes):
            continue
        _utf16_len, pos = _read_uleb128(dex_bytes, str_data_off)
        end = dex_bytes.find(b"\x00", pos, min(len(dex_bytes), pos + 4096))
        if end == -1:
            continue
        s = dex_bytes[pos:end].decode("utf-8", errors="ignore")
        if s:
            strings.append(s)
    return strings


def analyze_apk_static(apk_path: str) -> dict:
    """Perform static DEX, URL/IP, native library, and hash analysis on an APK."""
    sha256 = hashlib.sha256()
    md5 = hashlib.md5()
    file_size = 0
    with open(apk_path, "rb") as f:
        while chunk := f.read(65536):
            sha256.update(chunk)
            md5.update(chunk)
            file_size += len(chunk)

    dex_files: list[str] = []
    native_libs: list[str] = []
    cert_files: list[str] = []
    all_strings: list[str] = []

    with zipfile.ZipFile(apk_path, "r") as zf:
        for name in zf.namelist():
            lower = name.lower()
            if re.fullmatch(r"classes\d*\.dex", lower):
                dex_files.append(name)
                try:
                    all_strings.extend(extract_dex_strings(zf.read(name)))
                except Exception:
                    pass
            elif lower.startswith("lib/") and lower.endswith(".so"):
                native_libs.append(name)
            elif lower.startswith("meta-inf/") and lower.endswith((".rsa", ".dsa", ".ec")):
                cert_files.append(name)

    matched_apis = []
    for entry in SUSPICIOUS_API_PATTERNS:
        hits = set()
        for s in all_strings:
            for pat in entry["patterns"]:
                if pat in s:
                    hits.add(pat)
        if hits:
            matched_apis.append(
                {
                    "id": entry["id"],
                    "label": entry["label"],
                    "severity": entry["severity"],
                    "matched_patterns": sorted(hits),
                }
            )

    urls: list[str] = []
    seen_urls = set()
    ips: list[str] = []
    seen_ips = set()

    for s in all_strings:
        if "http" in s:
            for u in URL_RE.findall(s):
                if not u.startswith(IGNORED_URL_PREFIXES) and u not in seen_urls:
                    seen_urls.add(u)
                    urls.append(u)
                    if len(urls) >= 40:
                        break
        for ip in IP_RE.findall(s):
            if ip not in IGNORED_IPS and ip not in seen_ips:
                seen_ips.add(ip)
                ips.append(ip)
                if len(ips) >= 30:
                    break

    return {
        "file_size_bytes": file_size,
        "sha256": sha256.hexdigest(),
        "md5": md5.hexdigest(),
        "dex_files": sorted(dex_files),
        "dex_strings_count": len(all_strings),
        "suspicious_apis": matched_apis,
        "urls": urls,
        "ips": ips,
        "native_libs": sorted(native_libs),
        "cert_files": sorted(cert_files),
    }
