"""Pure-Python Dalvik DEX -> Smali method/opcode extractor and local payload ML classifier."""

import os
import pickle
import re
import struct
import zipfile

from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.pipeline import Pipeline

from .static_analyzer import _read_uleb128, extract_dex_strings

# Subset of Dalvik opcodes most informative for Smali behavioral profiling
DALVIK_OPCODES = {
    0x1A: "const-string",
    0x1B: "const-string/jumbo",
    0x1C: "const-class",
    0x22: "new-instance",
    0x23: "new-array",
    0x27: "throw",
    0x52: "iget",
    0x59: "iput",
    0x60: "sget",
    0x67: "sput",
    0x6E: "invoke-virtual",
    0x6F: "invoke-super",
    0x70: "invoke-direct",
    0x71: "invoke-static",
    0x72: "invoke-interface",
    0x74: "invoke-virtual/range",
    0x75: "invoke-super/range",
    0x76: "invoke-direct/range",
    0x77: "invoke-static/range",
    0x78: "invoke-interface/range",
}

SMALI_SENSITIVE_SIGNATURES = [
    ("Landroid/telephony/SmsManager;->sendTextMessage", "high", "SMS Sending"),
    ("Landroid/telephony/SmsManager;->sendMultipartTextMessage", "high", "SMS Multipart Sending"),
    ("Ldalvik/system/DexClassLoader;", "high", "Dynamic DEX Payload Loading"),
    ("Ldalvik/system/InMemoryDexClassLoader;", "high", "In-Memory DEX Loading"),
    ("Ljava/lang/Runtime;->exec", "high", "Native Shell Execution"),
    ("Ljava/lang/ProcessBuilder;", "high", "Process Spawning"),
    ("Ljava/lang/reflect/Method;->invoke", "medium", "Java Reflection Invocation"),
    ("Ljava/lang/Class;->forName", "medium", "Dynamic Class Resolution"),
    ("Landroid/telephony/TelephonyManager;->getDeviceId", "medium", "Device IMEI Access"),
    ("Landroid/telephony/TelephonyManager;->getSubscriberId", "medium", "IMSI Subscriber Access"),
    ("Ljavax/crypto/Cipher;->getInstance", "low", "Cipher / Payload Decryption"),
    ("Landroid/accessibilityservice/AccessibilityService;", "medium", "Accessibility Service Hook"),
    ("Landroid/media/MediaRecorder;", "medium", "Audio/Video Recording"),
    ("Ljava/net/HttpURLConnection;", "low", "HTTP Network Client"),
]

# Baseline Smali token corpus for bootstrapping when no user APK training set is provided
_MALICIOUS_SMALI_SAMPLES = [
    "Landroid/telephony/SmsManager;->sendTextMessage Landroid/telephony/TelephonyManager;->getDeviceId Dalvik invoke-virtual const-string",
    "Ldalvik/system/DexClassLoader;->loadClass Ljava/lang/reflect/Method;->invoke Ljava/lang/Class;->forName Ljavax/crypto/Cipher;->getInstance invoke-static",
    "Ljava/lang/Runtime;->exec Ljava/lang/ProcessBuilder;->start const-string invoke-virtual new-instance",
    "Ldalvik/system/InMemoryDexClassLoader;-><init> Ljavax/crypto/Cipher;->doFinal Ljava/lang/reflect/Method;->invoke invoke-direct",
    "Landroid/accessibilityservice/AccessibilityService;->onAccessibilityEvent Landroid/telephony/SmsManager;->sendMultipartTextMessage invoke-virtual",
    "Landroid/media/MediaRecorder;->start Landroid/telephony/TelephonyManager;->getSubscriberId Ljava/net/HttpURLConnection;->getOutputStream invoke-virtual",
    "Ljava/lang/Runtime;->exec Landroid/telephony/SmsManager;->sendTextMessage Ldalvik/system/DexClassLoader;-><init> invoke-static const-string",
    "Ljava/lang/Class;->forName Ljava/lang/reflect/Method;->invoke Ljavax/crypto/Cipher;->getInstance Landroid/telephony/TelephonyManager;->getDeviceId",
]

_BENIGN_SMALI_SAMPLES = [
    "Landroid/app/Activity;->onCreate Landroid/widget/TextView;->setText Landroid/view/View;->setOnClickListener invoke-super invoke-virtual",
    "Landroidx/appcompat/app/AppCompatActivity;->onCreate Landroidx/recyclerview/widget/RecyclerView;->setAdapter invoke-virtual invoke-direct",
    "Landroid/widget/Button;->setOnClickListener Landroid/content/Intent;-><init> Landroid/app/Activity;->startActivity invoke-virtual",
    "Landroid/os/Bundle;->getString Landroid/content/SharedPreferences;->getString Landroid/widget/Toast;->makeText invoke-static invoke-virtual",
    "Ljava/util/ArrayList;->add Ljava/util/HashMap;->put Ljava/lang/StringBuilder;->append invoke-virtual invoke-direct",
    "Landroid/graphics/Canvas;->drawRect Landroid/graphics/Paint;->setColor Landroid/view/View;->onDraw invoke-virtual",
    "Landroid/media/MediaPlayer;->start Landroid/widget/SeekBar;->setProgress Landroid/app/Service;->onStartCommand invoke-virtual",
    "Ljava/net/HttpURLConnection;->getInputStream Lorg/json/JSONObject;->getString Landroid/widget/TextView;->setText invoke-virtual",
]


def _parse_dex_smali_features(dex_bytes: bytes, max_methods: int = 65536, max_classes: int = 4000) -> dict:
    """Extract Smali method signatures and Dalvik opcode counts from a single .dex buffer."""
    if len(dex_bytes) < 112 or not dex_bytes.startswith(b"dex\n"):
        return {"methods": [], "opcodes": {}, "class_count": 0, "method_count": 0}

    strings = extract_dex_strings(dex_bytes, max_strings=80000)

    type_ids_size, type_ids_off = struct.unpack_from("<II", dex_bytes, 64)
    method_ids_size, method_ids_off = struct.unpack_from("<II", dex_bytes, 88)
    class_defs_size, class_defs_off = struct.unpack_from("<II", dex_bytes, 96)

    def get_str(idx: int) -> str:
        return strings[idx] if 0 <= idx < len(strings) else ""

    type_names: list[str] = []
    if type_ids_off + type_ids_size * 4 <= len(dex_bytes):
        for i in range(type_ids_size):
            desc_idx = struct.unpack_from("<I", dex_bytes, type_ids_off + i * 4)[0]
            type_names.append(get_str(desc_idx))

    def get_type(idx: int) -> str:
        return type_names[idx] if 0 <= idx < len(type_names) else ""

    smali_methods: list[str] = []
    m_limit = min(method_ids_size, max_methods)
    if method_ids_off + m_limit * 8 <= len(dex_bytes):
        for i in range(m_limit):
            class_idx, _proto_idx, name_idx = struct.unpack_from("<HHI", dex_bytes, method_ids_off + i * 8)
            cls_name = get_type(class_idx)
            m_name = get_str(name_idx)
            if cls_name and m_name:
                smali_methods.append(f"{cls_name}->{m_name}")

    # Sample Dalvik opcodes from class_data_item -> code_item
    opcode_counts: dict[str, int] = {}
    c_limit = min(class_defs_size, max_classes)
    if class_defs_off + c_limit * 32 <= len(dex_bytes):
        for i in range(c_limit):
            class_data_off = struct.unpack_from("<I", dex_bytes, class_defs_off + i * 32 + 24)[0]
            if class_data_off == 0 or class_data_off >= len(dex_bytes):
                continue
            try:
                pos = class_data_off
                static_fields, pos = _read_uleb128(dex_bytes, pos)
                instance_fields, pos = _read_uleb128(dex_bytes, pos)
                direct_methods, pos = _read_uleb128(dex_bytes, pos)
                virtual_methods, pos = _read_uleb128(dex_bytes, pos)

                # Skip encoded_field entries (2 uleb128 each)
                for _ in range(static_fields + instance_fields):
                    _, pos = _read_uleb128(dex_bytes, pos)
                    _, pos = _read_uleb128(dex_bytes, pos)

                for _ in range(direct_methods + virtual_methods):
                    _, pos = _read_uleb128(dex_bytes, pos)
                    _, pos = _read_uleb128(dex_bytes, pos)
                    code_off, pos = _read_uleb128(dex_bytes, pos)
                    if code_off and code_off + 16 <= len(dex_bytes):
                        insns_size = struct.unpack_from("<I", dex_bytes, code_off + 12)[0]
                        insns_start = code_off + 16
                        insns_end = min(len(dex_bytes), insns_start + insns_size * 2)
                        for p in range(insns_start, insns_end, 2):
                            op = dex_bytes[p]
                            op_name = DALVIK_OPCODES.get(op)
                            if op_name:
                                opcode_counts[op_name] = opcode_counts.get(op_name, 0) + 1
            except Exception:
                continue

    return {
        "methods": smali_methods,
        "opcodes": opcode_counts,
        "class_count": class_defs_size,
        "method_count": method_ids_size,
    }


def extract_smali_profile(apk_path: str) -> dict:
    """Extract combined Smali methods, opcodes, and sensitive signatures from all DEX files."""
    all_methods: list[str] = []
    opcode_totals: dict[str, int] = {}
    total_classes = 0
    total_methods = 0

    with zipfile.ZipFile(apk_path, "r") as zf:
        for name in zf.namelist():
            if re.fullmatch(r"classes\d*\.dex", name.lower()):
                parsed = _parse_dex_smali_features(zf.read(name))
                all_methods.extend(parsed["methods"])
                total_classes += parsed["class_count"]
                total_methods += parsed["method_count"]
                for op, cnt in parsed["opcodes"].items():
                    opcode_totals[op] = opcode_totals.get(op, 0) + cnt

    matched_sigs = []
    seen_sigs = set()
    for sig, severity, label in SMALI_SENSITIVE_SIGNATURES:
        for m in all_methods:
            if sig in m and sig not in seen_sigs:
                seen_sigs.add(sig)
                matched_sigs.append(
                    {"signature": sig, "severity": severity, "label": label}
                )
                break

    # Build token document for TF-IDF Smali payload classifier
    tokens = []
    for m in all_methods:
        if any(prefix in m for prefix in ("Landroid/telephony/", "Ldalvik/system/", "Ljava/lang/Runtime", "Ljava/lang/reflect/", "Ljavax/crypto/", "Landroid/accessibilityservice/", "Landroid/media/", "Ljava/net/", "Landroid/app/", "Landroid/widget/", "Landroidx/")):
            tokens.append(m)
    for op, cnt in opcode_totals.items():
        tokens.extend([op] * min(cnt, 5))

    return {
        "total_classes": total_classes,
        "total_methods": total_methods,
        "total_opcodes": sum(opcode_totals.values()),
        "opcode_distribution": sorted(
            [{"opcode": k, "count": v} for k, v in opcode_totals.items()],
            key=lambda x: x["count"],
            reverse=True,
        )[:10],
        "matched_smali_apis": matched_sigs,
        "method_set": set(all_methods),
        "token_document": " ".join(tokens) if tokens else "empty_dex",
    }


class SmaliPayloadClassifier:
    """Local TF-IDF + RandomForest classifier operating on Smali method & opcode tokens."""

    def __init__(self, model_path: str):
        self.model_path = model_path
        self.pipeline = None
        self.model_source = ""
        self._load_or_bootstrap()

    def _load_or_bootstrap(self):
        if os.path.isfile(self.model_path):
            with open(self.model_path, "rb") as f:
                saved = pickle.load(f)
            self.pipeline = saved["pipeline"]
            self.model_source = saved.get("source", "Trained Smali payload model")
            return

        os.makedirs(os.path.dirname(self.model_path), exist_ok=True)
        texts = _MALICIOUS_SMALI_SAMPLES + _BENIGN_SMALI_SAMPLES
        labels = [1] * len(_MALICIOUS_SMALI_SAMPLES) + [0] * len(_BENIGN_SMALI_SAMPLES)

        self.pipeline = Pipeline(
            [
                ("tfidf", TfidfVectorizer(token_pattern=r"[^\s]+", ngram_range=(1, 2), max_features=1500)),
                ("clf", RandomForestClassifier(n_estimators=100, random_state=42)),
            ]
        )
        self.pipeline.fit(texts, labels)
        self.model_source = "Bootstrapped Smali signature model (re-trainable via train_smali.py)"

        with open(self.model_path, "wb") as f:
            pickle.dump({"pipeline": self.pipeline, "source": self.model_source}, f)

    def analyze_apk(self, apk_path: str) -> dict:
        profile = extract_smali_profile(apk_path)
        prob = float(self.pipeline.predict_proba([profile["token_document"]])[0][1])
        is_malicious = prob >= 0.5
        return {
            "total_classes": profile["total_classes"],
            "total_methods": profile["total_methods"],
            "total_opcodes": profile["total_opcodes"],
            "opcode_distribution": profile["opcode_distribution"],
            "matched_smali_apis": profile["matched_smali_apis"],
            "method_set": profile["method_set"],
            "payload_probability": prob,
            "is_malicious_payload": is_malicious,
            "verdict": "Suspicious Payload" if is_malicious else "Clean Bytecode",
            "model_source": self.model_source,
        }
