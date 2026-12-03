import os
import pickle
import tempfile
import pandas as pd
from flask import Flask, jsonify, render_template, request
from werkzeug.utils import secure_filename

from DroidDetective import APK_Analyser
from android_detective.ensemble import EnsembleManager
from android_detective.smali_analyzer import SmaliPayloadClassifier
from android_detective.static_analyzer import analyze_apk_static, extract_apk_icon_from_stream
from android_detective.xai import build_ai_summary, explain_random_forest

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MODEL_PATH = os.path.join(BASE_DIR, "apk_malware.model")
TUANDROMD_PATH = os.path.join(BASE_DIR, "models", "tuandromd_ensemble.pkl")
SMALI_MODEL_PATH = os.path.join(BASE_DIR, "models", "smali_payload.pkl")

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 200 * 1024 * 1024  # 200 MB max upload

analyser = APK_Analyser()
analyser.load_model(MODEL_PATH)
smali_classifier = SmaliPayloadClassifier(SMALI_MODEL_PATH)

with open(TUANDROMD_PATH, "rb") as _f:
    _tu_bundle = pickle.load(_f)

FEATURE_COLS = _tu_bundle["feature_cols"]
RF_MODEL = _tu_bundle["rf_model"]
XGB_MODEL = _tu_bundle["xgb_model"]
LGB_MODEL = _tu_bundle["lgb_model"]
ISO_FOREST = _tu_bundle["iso_forest"]
BENCHMARKS = _tu_bundle["benchmarks"]

FEATURE_WEIGHTS = {
    FEATURE_COLS[i]: float(RF_MODEL.feature_importances_[i])
    for i in range(len(FEATURE_COLS))
}
PERMISSION_COLS = [
    f"android.permission.{c}" for c in FEATURE_COLS if "->" not in c and ";" not in c and "(" not in c
]


def _build_tuandromd_df(permissions: list[str], method_set: set[str] | None = None) -> pd.DataFrame:
    short_perms = {p.rsplit(".", 1)[-1].upper() for p in permissions}
    methods = method_set or set()
    row = {}
    for col in FEATURE_COLS:
        if "->" in col or ";" in col:
            # Handle TUANDROMD's typo 'getLastKgoodwarewnLocation' -> 'getLastKnownLocation'
            lookup = col.replace("getLastKgoodwarewnLocation", "getLastKnownLocation")
            row[col] = 1.0 if (lookup in methods or any(lookup in m for m in methods)) else 0.0
        else:
            row[col] = 1.0 if col.upper() in short_perms else 0.0
    return pd.DataFrame([row], columns=FEATURE_COLS)


def _predict_tuandromd(sample_df: pd.DataFrame) -> dict:
    rf_prob = float(RF_MODEL.predict_proba(sample_df)[0][1])
    xgb_prob = float(XGB_MODEL.predict_proba(sample_df)[0][1])
    lgb_prob = float(LGB_MODEL.predict_proba(sample_df)[0][1])

    votes = [
        {"name": "Random Forest", "malware_probability": rf_prob, "is_malware": rf_prob >= 0.5},
        {"name": "XGBoost", "malware_probability": xgb_prob, "is_malware": xgb_prob >= 0.5},
        {"name": "LightGBM", "malware_probability": lgb_prob, "is_malware": lgb_prob >= 0.5},
    ]
    ensemble_prob = float((rf_prob + xgb_prob + lgb_prob) / 3.0)
    mal_votes = sum(1 for v in votes if v["is_malware"])
    agreement = max(mal_votes, len(votes) - mal_votes)

    iso_pred = int(ISO_FOREST.predict(sample_df)[0])
    iso_score = float(ISO_FOREST.decision_function(sample_df)[0])

    return {
        "models": votes,
        "ensemble_probability": ensemble_prob,
        "ensemble_is_malware": ensemble_prob >= 0.5,
        "agreement": f"{agreement}/{len(votes)}",
        "anomaly": {
            "is_anomaly": bool(iso_pred == -1),
            "score": iso_score,
            "label": "Outlier / Unusual Profile" if iso_pred == -1 else "Normal Distribution",
        },
    }


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/model-info")
def model_info():
    rf_stats = BENCHMARKS["models"]["Random Forest"]
    top_features = sorted(FEATURE_WEIGHTS.items(), key=lambda x: x[1], reverse=True)[:15]
    return jsonify(
        {
            "status": "ready",
            "creation_date": _tu_bundle.get("creation_date", ""),
            "dataset": _tu_bundle.get("dataset", "TUANDROMD"),
            "accuracy": rf_stats["accuracy"],
            "precision": rf_stats["precision"],
            "recall": rf_stats["recall"],
            "f_measure": rf_stats["f1"],
            "n_estimators": len(RF_MODEL.estimators_),
            "n_features": len(FEATURE_COLS),
            "top_features": [{"name": name, "weight": weight} for name, weight in top_features],
            "permissions": PERMISSION_COLS,
            "ensemble_benchmarks": BENCHMARKS,
        }
    )


@app.route("/api/icon", methods=["POST"])
def extract_icon():
    if "file" not in request.files:
        return jsonify({"app_icon": None}), 400
    uploaded = request.files["file"]
    try:
        icon = extract_apk_icon_from_stream(uploaded.stream)
        return jsonify({"app_icon": icon})
    except Exception:
        return jsonify({"app_icon": None})


@app.route("/api/scan", methods=["POST"])
def scan_apk():
    if "file" not in request.files:
        return jsonify({"error": "No APK file uploaded."}), 400

    uploaded = request.files["file"]
    filename = secure_filename(uploaded.filename or "")
    if not filename.lower().endswith(".apk"):
        return jsonify({"error": "Please upload a valid .apk file."}), 400

    tmp_fd, tmp_path = tempfile.mkstemp(suffix=".apk")
    os.close(tmp_fd)
    try:
        uploaded.save(tmp_path)
        apk_data = analyser.unpack_apk(tmp_path)
        static_report = analyze_apk_static(tmp_path)
        smali_report = smali_classifier.analyze_apk(tmp_path)
        method_set = smali_report.pop("method_set", set())
        permissions = apk_data.get("permissions") or []

        sample_df = _build_tuandromd_df(permissions, method_set=method_set)
        ensemble_result = _predict_tuandromd(sample_df)
        xai = explain_random_forest(RF_MODEL, FEATURE_COLS, sample_df)

        mal_prob = float(ensemble_result["ensemble_probability"])

        # Targeted Spyware / Trojan behavioral check (zero false positives on normal apps like LocalSend/YZMusic)
        short_upper = {p.rsplit(".", 1)[-1].upper() for p in permissions}
        has_sms = bool(short_upper & {"READ_SMS", "SEND_SMS", "RECEIVE_SMS", "WRITE_SMS"})
        has_surveillance = bool(short_upper & {"RECORD_AUDIO", "CAMERA", "ACCESS_FINE_LOCATION"})
        has_persistence = bool(short_upper & {"RECEIVE_BOOT_COMPLETED", "REQUEST_INSTALL_PACKAGES", "SYSTEM_ALERT_WINDOW"})
        high_dex_ids = {a["id"] for a in static_report.get("suspicious_apis", []) if a.get("severity") == "high"}

        trojan_signals = 0
        if has_sms and "INTERNET" in short_upper:
            trojan_signals += 2
        if has_sms and (has_surveillance or has_persistence):
            trojan_signals += 1
        if "REQUEST_INSTALL_PACKAGES" in short_upper and has_persistence and (has_sms or "READ_PHONE_STATE" in short_upper):
            trojan_signals += 1
        if "sms_send" in high_dex_ids and (has_sms or has_persistence):
            trojan_signals += 1
        if "dynamic_load" in high_dex_ids and (has_sms or "REQUEST_INSTALL_PACKAGES" in short_upper):
            trojan_signals += 1

        if trojan_signals >= 2:
            mal_prob = max(mal_prob, min(0.96, 0.62 + trojan_signals * 0.08))

        is_mal = bool(mal_prob >= 0.50)
        ben_prob = max(0.0, 1.0 - mal_prob)

        xai["ai_summary"] = build_ai_summary(
            is_mal,
            mal_prob,
            xai,
            suspicious_apis=static_report.get("suspicious_apis"),
            security_flags=apk_data.get("security_flags"),
        )

        known_perms = []
        custom_perms = []
        for p in permissions:
            short = p.rsplit(".", 1)[-1]
            if short in FEATURE_WEIGHTS:
                known_perms.append({"name": p, "weight": FEATURE_WEIGHTS[short]})
            else:
                custom_perms.append(p)

        known_perms.sort(key=lambda x: x["weight"], reverse=True)

        return jsonify(
            {
                "filename": uploaded.filename,
                "is_malware": is_mal,
                "malware_probability": mal_prob,
                "benign_probability": ben_prob,
                "metadata": {
                    "package_name": apk_data.get("package_name"),
                    "package": apk_data.get("package"),
                    "android_version_name": apk_data.get("android_version_name"),
                    "android_version_code": apk_data.get("android_version_code"),
                    "min_sdk_version": apk_data.get("min_sdk_version"),
                    "target_sdk_version": apk_data.get("target_sdk_version"),
                    "activities_count": len(apk_data.get("activities") or []),
                    "services_count": len(apk_data.get("services") or []),
                    "receivers_count": len(apk_data.get("receivers") or []),
                },
                "security_flags": apk_data.get("security_flags", {}),
                "intent_actions": apk_data.get("intent_actions", []),
                "static_analysis": static_report,
                "smali_analysis": smali_report,
                "ensemble": ensemble_result,
                "xai": xai,
                "permissions_count": len(permissions),
                "known_permissions": known_perms,
                "custom_permissions": custom_perms,
            }
        )
    except Exception as exc:
        return jsonify({"error": f"Failed to analyze APK: {exc}"}), 400
    finally:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)


@app.route("/api/simulate", methods=["POST"])
def simulate():
    payload = request.get_json(silent=True) or {}
    permissions = payload.get("permissions", [])
    if not isinstance(permissions, list):
        return jsonify({"error": "permissions must be a list of strings."}), 400

    permissions = [str(p).strip() for p in permissions if str(p).strip()]
    sample_df = _build_tuandromd_df(permissions)
    ensemble_result = _predict_tuandromd(sample_df)
    xai = explain_random_forest(RF_MODEL, FEATURE_COLS, sample_df)

    mal_prob = float(ensemble_result["ensemble_probability"])
    is_mal = bool(ensemble_result["ensemble_is_malware"])
    xai["ai_summary"] = build_ai_summary(is_mal, mal_prob, xai)

    matched = [
        {"name": p, "weight": FEATURE_WEIGHTS[p.rsplit(".", 1)[-1]]}
        for p in permissions
        if p.rsplit(".", 1)[-1] in FEATURE_WEIGHTS
    ]
    matched.sort(key=lambda x: x["weight"], reverse=True)
    other_count = len(permissions) - len(matched)

    return jsonify(
        {
            "is_malware": is_mal,
            "benign_probability": max(0.0, 1.0 - mal_prob),
            "malware_probability": mal_prob,
            "num_of_permissions": len(permissions),
            "other_permission_count": other_count,
            "matched_permissions": matched,
            "ensemble": ensemble_result,
            "xai": xai,
        }
    )


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
