# Android Detective

An AI/ML-powered Android APK malware analysis & static security inspection framework featuring a **4-model TUANDROMD ensemble** (Random Forest, XGBoost, LightGBM, IsolationForest), **Smali/DEX bytecode payload classification**, **Tree-Path Explainable AI (XAI)**, and a dark editorial web UI.

---

## Key Features
- **Multi-Model AI Ensemble (TUANDROMD):** Trained on 4,464 real Android apps across 241 permission + Smali API features (`Random Forest`, `XGBoost`, `LightGBM`, and `IsolationForest` zero-day anomaly detector) with Soft Voting and a targeted Spyware/Trojan behavioral guard.
- **Explainable AI (XAI):** Exact Random Forest decision-path feature contributions showing which permissions/APIs pushed each APK toward **Malware** or **Benign**, paired with a plain-English AI summary.
- **Pure-Python APK & Smali/DEX Static Analyzer:** No `androguard` or `apktool`/Java required:
  - Binary `AndroidManifest.xml` (AXML) parser: permissions, components (`activities`, `services`, `receivers`), intent actions, and security flags (`debuggable`, `allowBackup`, `usesCleartextTraffic`).
  - `classes*.dex` Smali method & Dalvik opcode extractor + `TF-IDF + RandomForest` payload classifier.
  - Hardcoded URL/IPv4 extraction, native `.so` library & ABI inspection, `assets/` payload checks, automatic app icon preview, SHA-256/MD5 hashes, and JSON report export.
- **Interactive Web UI:**
  - **01 / APK Scanner:** Drag-and-drop `.apk` analysis with instant app icon preview and full forensic breakdown.
  - **02 / Permission Simulator:** Live 213-permission simulator with Benign/Spyware presets.
  - **03 / Model Insights:** Multi-model benchmark comparison and top weighted features.

---

## Project Structure

```
├── app.py                        # Flask API & web server
├── DroidDetective.py             # Legacy CLI & Random Forest analyzer
├── android_detective/            # Core static, Smali, ensemble & XAI modules
│   ├── __init__.py
│   ├── axml_parser.py            # Pure-Python AndroidManifest.xml parser
│   ├── ensemble.py               # Multi-model ensemble helper
│   ├── model_compat.py           # scikit-learn 1.0.x -> 1.9.x model loader
│   ├── smali_analyzer.py         # Pure-Python DEX -> Smali & payload ML
│   ├── static_analyzer.py        # DEX APIs, URLs/IPs, hashes, icons & .so scanner
│   └── xai.py                    # Tree-path Explainable AI (XAI)
├── scripts/                      # Offline training & benchmarking scripts
│   ├── train_tuandromd.py        # Train RF/XGB/LGBM/IsolationForest on TUANDROMD
│   ├── train_ensemble.py         # Generic CSV multi-model trainer
│   └── train_smali.py            # Train Smali/DEX payload classifier on APKs
├── data/
│   └── TUANDROMD.csv             # TUANDROMD dataset (4,464 real Android apps)
├── models/
│   ├── tuandromd_ensemble.pkl    # Primary 4-model TUANDROMD ensemble
│   └── smali_payload.pkl         # Smali/DEX TF-IDF + RandomForest classifier
├── static/                       # Frontend CSS, JS & favicon.svg
├── templates/                    # Web UI template
├── tests/                        # Automated API & analyzer unit tests
├── run.bat                       # Windows one-click launcher
└── apk_malware.model             # Legacy pre-trained Random Forest model
```

---

## Installation

### Prerequisites
- Python 3.10+ (tested on Python 3.14 on Windows)

### 1. Clone the repository
```bash
git clone https://github.com/BROHUHA/Android-Detective.git
cd Android-Detective
```

### 2. Create a virtual environment (recommended)
```bash
python -m venv .venv
# Windows
.venv\Scripts\activate
# macOS / Linux
source .venv/bin/activate
```

### 3. Install dependencies
```bash
pip install flask pandas numpy scikit-learn xgboost lightgbm
```
*(Or for the legacy CLI environment: `pip install -r REQUIREMENTS.txt`.)*

---

## Getting Started

### 1. Run the Web UI
- **Windows (one-click):** Double-click `run.bat`
- **Command line:**
```bash
python app.py
```
Open **`http://127.0.0.1:5000`** in your browser.

### 2. Run Automated Tests
```bash
python -m unittest discover -s tests -v
```

### 3. Re-train Models
```bash
# Re-train the 4-model TUANDROMD ensemble
python scripts/train_tuandromd.py

# Re-train the Smali/DEX payload classifier on labeled APK folders
python scripts/train_smali.py --malware-dir path/to/malware --normal-dir path/to/benign
```

### 4. Legacy CLI Usage
```bash
python DroidDetective.py myAndroidApp.apk [output.json]
```

---

## Model Benchmarks (TUANDROMD · 4,464 Apps · 5-Fold CV)

| Model | Accuracy | Precision | Recall | F1-Score | ROC-AUC | 5-Fold CV |
|---|---:|---:|---:|---:|---:|---:|
| **Random Forest** (200 trees) | 99.89% | 99.86% | 100.00% | 99.93% | 1.0000 | 99.05% |
| **LightGBM** | 99.66% | 99.58% | 100.00% | 99.79% | 0.9999 | 98.80% |
| **XGBoost** | 99.22% | 99.58% | 99.44% | 99.51% | 0.9998 | 98.35% |
| **IsolationForest** | Unsupervised | — | — | — | — | Goodware outlier detection |

---

## License
[GNU General Public License v3.0](https://choosealicense.com/licenses/gpl-3.0/)
