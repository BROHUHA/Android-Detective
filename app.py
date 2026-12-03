import os
import tempfile
import pandas as pd
from flask import Flask, jsonify, render_template, request
from werkzeug.utils import secure_filename

from DroidDetective import APK_Analyser
from android_detective.ensemble import EnsembleManager
from android_detective.static_analyzer import analyze_apk_static, extract_apk_icon_from_stream
from android_detective.xai import build_ai_summary, explain_random_forest

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MODEL_PATH = os.path.join(BASE_DIR, "apk_malware.model")
ENSEMBLE_PATH = os.path.join(BASE_DIR, "models", "ensemble_bundle.pkl")

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 200 * 1024 * 1024  # 200 MB max upload

analyser = APK_Analyser()
analyser.load_model(MODEL_PATH)

FEATURE_COLS = analyser.colums[:-1]
PERMISSION_COLS = [c for c in FEATURE_COLS if c not in ("other_permission", "num_of_permissions")]
FEATURE_WEIGHTS = {
    FEATURE_COLS[i]: float(analyser.model.feature_importances_[i])
    for i in range(len(analyser.model.feature_importances_))
}
ensemble = EnsembleManager(analyser.model, FEATURE_COLS, ENSEMBLE_PATH)


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/model-info")
def model_info():
    top_features = sorted(FEATURE_WEIGHTS.items(), key=lambda x: x[1], reverse=True)[:15]
    return jsonify(
        {
            "status": "ready",
            "creation_date": analyser.creation_date,
            "accuracy": analyser.accuracy,
            "precision": analyser.precision,
            "recall": analyser.recall,
            "f_measure": analyser.f_measure,
            "n_estimators": len(analyser.model.estimators_),
            "n_features": len(FEATURE_COLS),
            "top_features": [
                {"name": name, "weight": weight} for name, weight in top_features
            ],
            "permissions": PERMISSION_COLS,
            "ensemble_benchmarks": ensemble.benchmarks,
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
        result, apk_data = analyser.identify(tmp_path, MODEL_PATH)
        static_report = analyze_apk_static(tmp_path)
        permissions = apk_data.get("permissions") or []

        vec = analyser.apk_variables_to_df_friendly_list({"permissions": permissions}, is_malware=None)
        sample_df = pd.DataFrame([vec], columns=FEATURE_COLS)
        ensemble_result = ensemble.predict_all(sample_df)
        xai = explain_random_forest(analyser.model, FEATURE_COLS, sample_df)
        is_mal = bool(int(result) == 1)
        mal_prob = apk_data.get("malware_probability", 0.0)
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
            if p in FEATURE_WEIGHTS:
                known_perms.append({"name": p, "weight": FEATURE_WEIGHTS[p]})
            else:
                custom_perms.append(p)

        known_perms.sort(key=lambda x: x["weight"], reverse=True)

        return jsonify(
            {
                "filename": uploaded.filename,
                "is_malware": bool(int(result) == 1),
                "malware_probability": apk_data.get("malware_probability", 0.0),
                "benign_probability": apk_data.get("benign_probability", 0.0),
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
    pred = analyser.predict_permissions(permissions, MODEL_PATH)

    matched = [
        {"name": p, "weight": FEATURE_WEIGHTS[p]}
        for p in permissions
        if p in FEATURE_WEIGHTS
    ]
    matched.sort(key=lambda x: x["weight"], reverse=True)
    pred["matched_permissions"] = matched

    vec = analyser.apk_variables_to_df_friendly_list({"permissions": permissions}, is_malware=None)
    sample_df = pd.DataFrame([vec], columns=FEATURE_COLS)
    pred["ensemble"] = ensemble.predict_all(sample_df)
    xai = explain_random_forest(analyser.model, FEATURE_COLS, sample_df)
    xai["ai_summary"] = build_ai_summary(pred["is_malware"], pred["malware_probability"], xai)
    pred["xai"] = xai
    return jsonify(pred)


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
