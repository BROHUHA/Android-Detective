import struct
import zipfile


RES_STRING_POOL_TYPE = 0x0001
RES_XML_TYPE = 0x0003
RES_XML_START_NAMESPACE_TYPE = 0x0100
RES_XML_END_NAMESPACE_TYPE = 0x0101
RES_XML_START_ELEMENT_TYPE = 0x0102
RES_XML_END_ELEMENT_TYPE = 0x0103
RES_XML_CDATA_TYPE = 0x0104
RES_XML_RESOURCE_MAP_TYPE = 0x0180

UTF8_FLAG = 1 << 8

TYPE_REFERENCE = 0x01
TYPE_STRING = 0x03
TYPE_INT_DEC = 0x10
TYPE_INT_HEX = 0x11
TYPE_INT_BOOLEAN = 0x12


def _read_utf8_len(data: bytes, offset: int) -> tuple[int, int]:
    val = data[offset]
    if val & 0x80:
        val = ((val & 0x7F) << 8) | data[offset + 1]
        return val, offset + 2
    return val, offset + 1


def _read_utf16_len(data: bytes, offset: int) -> tuple[int, int]:
    val = struct.unpack_from("<H", data, offset)[0]
    if val & 0x8000:
        val = ((val & 0x7FFF) << 16) | struct.unpack_from("<H", data, offset + 2)[0]
        return val, offset + 4
    return val, offset + 2


def _parse_string_pool(data: bytes, chunk_start: int) -> list[str]:
    header_size, _chunk_size, string_count, _style_count, flags, strings_start, _styles_start = (
        struct.unpack_from("<HIIIIII", data, chunk_start + 2)
    )
    is_utf8 = bool(flags & UTF8_FLAG)
    offsets_start = chunk_start + header_size
    offsets = struct.unpack_from(f"<{string_count}I", data, offsets_start)
    pool_base = chunk_start + strings_start

    strings: list[str] = []
    for rel_off in offsets:
        pos = pool_base + rel_off
        if is_utf8:
            _, pos = _read_utf8_len(data, pos)
            byte_len, pos = _read_utf8_len(data, pos)
            raw = data[pos : pos + byte_len]
            strings.append(raw.decode("utf-8", errors="replace"))
        else:
            char_len, pos = _read_utf16_len(data, pos)
            raw = data[pos : pos + char_len * 2]
            strings.append(raw.decode("utf-16-le", errors="replace"))
    return strings


def parse_axml_manifest(data: bytes) -> dict:
    """Parse an Android binary XML (AXML) AndroidManifest.xml into metadata & permissions."""
    if len(data) < 8:
        raise ValueError("Invalid AndroidManifest.xml: file too small")

    file_type, header_size, file_size = struct.unpack_from("<HHI", data, 0)
    if file_type != RES_XML_TYPE:
        raise ValueError(f"Invalid AXML header type: 0x{file_type:04x}")

    pos = header_size
    end = min(len(data), file_size)
    strings: list[str] = []

    info = {
        "package_name": None,
        "package": None,
        "icon": None,
        "permissions": [],
        "activities": [],
        "services": [],
        "receivers": [],
        "intent_actions": [],
        "security_flags": {
            "debuggable": False,
            "allow_backup": True,
            "uses_cleartext_traffic": None,
        },
        "android_version_code": None,
        "android_version_name": None,
        "min_sdk_version": None,
        "max_sdk_version": None,
        "target_sdk_version": None,
        "effective_sdk_version": None,
    }

    seen_permissions = set()
    seen_activities = set()
    seen_services = set()
    seen_receivers = set()
    seen_actions = set()

    def get_str(idx: int) -> str | None:
        if 0 <= idx < len(strings):
            return strings[idx]
        return None

    while pos + 8 <= end:
        chunk_type, chunk_header_size, chunk_size = struct.unpack_from("<HHI", data, pos)
        if chunk_size < 8 or pos + chunk_size > end:
            break

        if chunk_type == RES_STRING_POOL_TYPE:
            strings = _parse_string_pool(data, pos)
        elif chunk_type == RES_XML_START_ELEMENT_TYPE:
            # ResXMLTree_node (16 bytes) + ResXMLTree_attrExt (20 bytes)
            name_idx = struct.unpack_from("<I", data, pos + 20)[0]
            attr_start, attr_size, attr_count = struct.unpack_from("<HHH", data, pos + 24)
            tag = get_str(name_idx) or ""

            attrs = {}
            attr_base = pos + chunk_header_size + attr_start
            for i in range(attr_count):
                a_off = attr_base + i * attr_size
                if a_off + 20 > pos + chunk_size:
                    break
                _ns, a_name_idx, raw_val_idx, _v_size, _res0, v_type, v_data = struct.unpack_from(
                    "<IIIHBBI", data, a_off
                )
                attr_name = get_str(a_name_idx)
                if not attr_name:
                    continue

                if v_type == TYPE_STRING:
                    val = get_str(v_data) if v_data != 0xFFFFFFFF else get_str(raw_val_idx)
                elif v_type == TYPE_INT_DEC:
                    val = struct.unpack("<i", struct.pack("<I", v_data))[0]
                elif v_type == TYPE_INT_HEX:
                    val = hex(v_data)
                elif v_type == TYPE_INT_BOOLEAN:
                    val = bool(v_data)
                elif v_type == TYPE_REFERENCE:
                    val = f"@0x{v_data:08x}"
                else:
                    val = get_str(raw_val_idx) if raw_val_idx != 0xFFFFFFFF else str(v_data)

                attrs[attr_name] = val

            if tag == "manifest":
                info["package"] = attrs.get("package")
                info["android_version_code"] = (
                    str(attrs["versionCode"]) if attrs.get("versionCode") is not None else None
                )
                info["android_version_name"] = (
                    str(attrs["versionName"]) if attrs.get("versionName") is not None else None
                )
            elif tag == "uses-sdk":
                if attrs.get("minSdkVersion") is not None:
                    info["min_sdk_version"] = str(attrs["minSdkVersion"])
                if attrs.get("maxSdkVersion") is not None:
                    info["max_sdk_version"] = str(attrs["maxSdkVersion"])
                if attrs.get("targetSdkVersion") is not None:
                    info["target_sdk_version"] = str(attrs["targetSdkVersion"])
                    info["effective_sdk_version"] = str(attrs["targetSdkVersion"])
            elif tag in ("uses-permission", "uses-permission-sdk-23"):
                perm = attrs.get("name")
                if isinstance(perm, str) and perm and perm not in seen_permissions:
                    seen_permissions.add(perm)
                    info["permissions"].append(perm)
            elif tag == "application":
                label = attrs.get("label")
                if isinstance(label, str) and not label.startswith("@0x"):
                    info["package_name"] = label
                if "debuggable" in attrs:
                    info["security_flags"]["debuggable"] = bool(attrs["debuggable"])
                if "allowBackup" in attrs:
                    info["security_flags"]["allow_backup"] = bool(attrs["allowBackup"])
                if "usesCleartextTraffic" in attrs:
                    info["security_flags"]["uses_cleartext_traffic"] = bool(attrs["usesCleartextTraffic"])
            elif tag == "activity":
                act = attrs.get("name")
                if isinstance(act, str) and act and act not in seen_activities:
                    seen_activities.add(act)
                    info["activities"].append(act)
            elif tag == "service":
                svc = attrs.get("name")
                if isinstance(svc, str) and svc and svc not in seen_services:
                    seen_services.add(svc)
                    info["services"].append(svc)
            elif tag == "receiver":
                rcv = attrs.get("name")
                if isinstance(rcv, str) and rcv and rcv not in seen_receivers:
                    seen_receivers.add(rcv)
                    info["receivers"].append(rcv)
            elif tag == "action":
                act_name = attrs.get("name")
                if isinstance(act_name, str) and act_name and act_name not in seen_actions:
                    seen_actions.add(act_name)
                    info["intent_actions"].append(act_name)

        pos += chunk_size

    if not info["package_name"]:
        info["package_name"] = info["package"] or "Unknown App"

    return info


def unpack_apk_fallback(apk_path: str) -> dict:
    """Extract AndroidManifest.xml metadata and permissions from an APK without androguard."""
    with zipfile.ZipFile(apk_path, "r") as zf:
        if "AndroidManifest.xml" not in zf.namelist():
            raise ValueError("AndroidManifest.xml not found in APK archive")
        manifest_bytes = zf.read("AndroidManifest.xml")
    return parse_axml_manifest(manifest_bytes)
