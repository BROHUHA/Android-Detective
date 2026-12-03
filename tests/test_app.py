import io
import struct
import unittest
import zipfile

from app import app


def _build_synthetic_apk() -> io.BytesIO:
    strings = [
        "manifest",
        "package",
        "com.test.static",
        "uses-permission",
        "name",
        "android.permission.INTERNET",
        "application",
        "debuggable",
        "receiver",
        "com.test.BootReceiver",
    ]
    enc, offsets, cur = [], [], 0
    for s in strings:
        offsets.append(cur)
        b = s.encode("utf-16-le")
        chunk = struct.pack("<H", len(s)) + b + b"\x00\x00"
        enc.append(chunk)
        cur += len(chunk)
    pool_data = b"".join(enc)
    while len(pool_data) % 4:
        pool_data += b"\x00"
    sp_header_size = 28
    strings_start = sp_header_size + 4 * len(strings)
    sp_size = strings_start + len(pool_data)
    sp = (
        struct.pack("<HHIIIIII", 0x0001, sp_header_size, sp_size, len(strings), 0, 0, strings_start, 0)
        + struct.pack(f"<{len(strings)}I", *offsets)
        + pool_data
    )

    def start_el(tag_idx, attrs):
        attr_bytes = b"".join(
            struct.pack("<IIIHBBI", 0xFFFFFFFF, n, v if t == 0x03 else 0xFFFFFFFF, 8, 0, t, v)
            for n, t, v in attrs
        )
        ext = struct.pack("<IIHHHHHH", 0xFFFFFFFF, tag_idx, 20, 20, len(attrs), 0, 0, 0)
        node_hdr = struct.pack("<HHIII", 0x0102, 16, 16 + len(ext) + len(attr_bytes), 1, 0xFFFFFFFF)
        return node_hdr + ext + attr_bytes

    body = (
        sp
        + start_el(0, [(1, 0x03, 2)])
        + start_el(3, [(4, 0x03, 5)])
        + start_el(6, [(7, 0x12, 1)])
        + start_el(8, [(4, 0x03, 9)])
    )
    axml = struct.pack("<HHI", 0x0003, 8, 8 + len(body)) + body

    dex_strs = ["SmsManager", "sendTextMessage", "DexClassLoader", "https://evil.example.com/c2", "192.168.1.50"]
    str_ids_off = 112
    str_data_off = str_ids_off + 4 * len(dex_strs)
    str_ids = []
    str_data = bytearray()
    for s in dex_strs:
        str_ids.append(str_data_off + len(str_data))
        b = s.encode("utf-8")
        str_data.append(len(b))
        str_data.extend(b)
        str_data.append(0)
    dex_hdr = bytearray(112)
    dex_hdr[0:8] = b"dex\n035\x00"
    struct.pack_into("<II", dex_hdr, 56, len(dex_strs), str_ids_off)
    dex_bytes = bytes(dex_hdr) + struct.pack(f"<{len(dex_strs)}I", *str_ids) + bytes(str_data)

    apk_buf = io.BytesIO()
    with zipfile.ZipFile(apk_buf, "w") as zf:
        zf.writestr("AndroidManifest.xml", axml)
        zf.writestr("classes.dex", dex_bytes)
        zf.writestr("lib/arm64-v8a/libpayload.so", b"\x7fELF")
        zf.writestr("META-INF/CERT.RSA", b"dummy")
        zf.writestr("res/mipmap-xxhdpi-v4/ic_launcher.png", b"\x89PNG\r\n\x1a\n")
    apk_buf.seek(0)
    return apk_buf


class AndroidDetectiveTests(unittest.TestCase):
    def setUp(self):
        self.client = app.test_client()

    def test_index_and_static_assets(self):
        res = self.client.get("/")
        self.assertEqual(res.status_code, 200)
        self.assertIn(b"Android Detective", res.data)

    def test_model_info(self):
        res = self.client.get("/api/model-info")
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["status"], "ready")
        self.assertEqual(data["n_estimators"], 200)
        self.assertGreater(len(data["permissions"]), 200)

    def test_simulate_malware_preset(self):
        res = self.client.post(
            "/api/simulate",
            json={
                "permissions": [
                    "android.permission.WRITE_SMS",
                    "android.permission.READ_SMS",
                    "android.permission.INTERNET",
                    "android.permission.RECEIVE_BOOT_COMPLETED",
                    "android.permission.SYSTEM_ALERT_WINDOW",
                    "android.permission.WRITE_EXTERNAL_STORAGE",
                    "android.permission.GET_TASKS",
                    "android.permission.WAKE_LOCK",
                ]
            },
        )
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertTrue(data["is_malware"])
        self.assertGreater(data["malware_probability"], 0.5)
        self.assertIn("xai", data)
        self.assertTrue(len(data["xai"]["top_risk_drivers"]) > 0)
        self.assertIn("Malware", data["xai"]["ai_summary"])
        self.assertIn("ensemble", data)
        self.assertEqual(len(data["ensemble"]["models"]), 3)
        self.assertIn("anomaly", data["ensemble"])

    def test_scan_synthetic_apk(self):
        apk_buf = _build_synthetic_apk()
        res = self.client.post(
            "/api/scan",
            data={"file": (apk_buf, "synthetic.apk")},
            content_type="multipart/form-data",
        )
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertEqual(data["metadata"]["package"], "com.test.static")
        self.assertTrue(data["security_flags"]["debuggable"])
        api_ids = [a["id"] for a in data["static_analysis"]["suspicious_apis"]]
        self.assertIn("sms_send", api_ids)
        self.assertIn("dynamic_load", api_ids)
        self.assertIn("https://evil.example.com/c2", data["static_analysis"]["urls"])
        self.assertIn("192.168.1.50", data["static_analysis"]["ips"])
        self.assertIn("lib/arm64-v8a/libpayload.so", data["static_analysis"]["native_libs"])
        self.assertIn("smali_analysis", data)
        self.assertIn("payload_probability", data["smali_analysis"])
        # Synthetic APK with only INTERNET permission should remain Benign (no false positive)
        self.assertFalse(data["is_malware"])
        self.assertGreater(data["benign_probability"], 0.65)
        self.assertTrue(data["static_analysis"]["app_icon"].startswith("data:image/png;base64,"))
        self.assertIn("xai", data)
        self.assertTrue(bool(data["xai"]["ai_summary"]))
        self.assertIn("ensemble", data)
        self.assertEqual(len(data["ensemble"]["models"]), 3)


if __name__ == "__main__":
    unittest.main()
