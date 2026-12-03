# Android Detective — AI/ML Model Architecture & Technical Report

## 1. System Overview

**Android Detective** is a multi-model static malware analysis system for Android `.apk` packages. It combines **supervised ensemble learning**, **unsupervised zero-day anomaly detection**, **Smali/Dalvik bytecode NLP**, **Tree-Path Explainable AI (XAI)**, and **deterministic behavioral guards**—all executing 100% locally without external cloud APIs.

```mermaid
flowchart LR
    APK["Uploaded .apk"] --> AXML["AXML Parser (AndroidManifest.xml)"]
    APK --> DEX["DEX / Smali Parser (classes*.dex)"]
    AXML --> FEAT["241-Feature Vector (213 Perms + 28 APIs)"]
    DEX --> FEAT
    DEX --> SMALI["Smali TF-IDF + RF Payload Model"]
    FEAT --> RF["Random Forest (200 trees)"]
    FEAT --> XGB["XGBoost (200 trees)"]
    FEAT --> LGB["LightGBM (200 trees)"]
    FEAT --> ISO["IsolationForest (Anomaly)"]
    RF --> VOTE["Soft Vote Ensemble + Trojan Guard"]
    XGB --> VOTE
    LGB --> VOTE
    RF --> XAI["Tree-Path XAI & Summary"]
    VOTE --> REPORT["Final Verdict & Forensic Report"]
    SMALI --> REPORT
    ISO --> REPORT
    XAI --> REPORT
```

---

## 2. Dataset & Feature Engineering

### Primary Training Dataset: TUANDROMD
- **Source:** Tezpur University Android Malware Dataset ([data/TUANDROMD.csv](file:///c:/Users/abinb/Downloads/DroidDetective-main/DroidDetective-main/data/TUANDROMD.csv), UCI Dataset ID `855`).
- **Samples:** `4,464` valid Android applications (`3,565` malware, `899` goodware; `1` NaN-label row dropped).
- **Feature Space (`241` binary features):**
  - **213 Manifest Permission Features:** Extracted from `AndroidManifest.xml` via the pure-Python binary XML parser ([axml_parser.py](file:///c:/Users/abinb/Downloads/DroidDetective-main/DroidDetective-main/android_detective/axml_parser.py)) and matched by short permission name (e.g., `INTERNET`, `READ_SMS`, `RECEIVE_BOOT_COMPLETED`).
  - **28 Dalvik/Smali API Signatures:** Extracted from `classes*.dex` `type_ids` and `method_ids` tables via [smali_analyzer.py](file:///c:/Users/abinb/Downloads/DroidDetective-main/DroidDetective-main/android_detective/smali_analyzer.py) (e.g., `Ljava/lang/Runtime;->exec`, `Ljavax/crypto/Cipher;->doFinal`, `Landroid/telephony/SmsManager;->sendTextMessage`).

> [!NOTE]
> The TUANDROMD CSV contains a known column typo (`Landroid/location/LocationManager;->getLastKgoodwarewnLocation`). [app.py](file:///c:/Users/abinb/Downloads/DroidDetective-main/DroidDetective-main/app.py) maps standard `getLastKnownLocation` DEX references to that column automatically during inference.

---

## 3. Models & How Each One Works

### 3.1 Random Forest Classifier (Primary Bagging Model)
- **Configuration:** `RandomForestClassifier(n_estimators=200, max_depth=30, class_weight="balanced", random_state=42)`
- **How it works:** Trains 200 independent decision trees on bootstrap samples of the training data, selecting random feature subsets at each split. `class_weight="balanced"` compensates for the 4:1 malware-to-goodware ratio. Each tree outputs a class probability, and the forest averages all 200 trees.
- **Role in Android Detective:** Acts as one of three supervised voters in the ensemble and powers the **Tree-Path XAI** engine and global **Top 15 Weighted Features** chart.

### 3.2 XGBoost Classifier (Gradient Boosted Trees)
- **Configuration:** `XGBClassifier(n_estimators=200, max_depth=6, learning_rate=0.08, subsample=0.9, colsample_bytree=0.8, scale_pos_weight=neg/pos)`
- **How it works:** Builds 200 shallow trees sequentially, where each new tree fits the negative gradient (residual error) of the log-loss from the previous trees. Subsampling (`0.9`) and column subsampling (`0.8`) prevent overfitting on correlated permission pairs. `scale_pos_weight` (`899 / 2852 ≈ 0.315`) re-weights the majority malware class.

### 3.3 LightGBM Classifier (Histogram Gradient Boosting)
- **Configuration:** `LGBMClassifier(n_estimators=200, max_depth=10, learning_rate=0.08, class_weight="balanced")`
- **How it works:** Uses histogram-based leaf-wise tree growth rather than level-wise growth, allowing it to capture sharp, high-order interactions between specific permissions and API calls with low memory overhead and fast inference.

### 3.4 IsolationForest (Unsupervised Zero-Day Anomaly Detector)
- **Configuration:** `IsolationForest(n_estimators=150, contamination=0.05, random_state=42)`
- **How it works:** Unlike the supervised classifiers above, `IsolationForest` is trained **exclusively on goodware (`y == 0`)**. It isolates observations by randomly selecting a feature and split value; samples that require very few splits to isolate (short average path length) sit outside the normal benign distribution and are flagged as **Outlier / Unusual Profile** (`predict == -1`), helping surface zero-day permission combinations.

### 3.5 Smali / Dalvik Bytecode Payload Classifier
- **Implementation:** [smali_analyzer.py](file:///c:/Users/abinb/Downloads/DroidDetective-main/DroidDetective-main/android_detective/smali_analyzer.py) (`models/smali_payload.pkl`)
- **Pipeline:** `TfidfVectorizer(token_pattern=r"[^\s]+", ngram_range=(1, 2), max_features=1500)` → `RandomForestClassifier(n_estimators=100)`
- **How it works:** Parses `classes*.dex` `method_ids` (up to `65,536` methods per DEX) and decodes Dalvik bytecode opcodes (`invoke-virtual`, `invoke-static`, `const-string`, `new-instance`, etc.) from `code_item` instructions. It builds a token document of sensitive Android/Dalvik API calls and opcode frequencies, vectorizes 1–2 word n-grams via TF-IDF, and scores the bytecode payload independently of manifest permissions.
- **Re-training:** Can be re-trained on full APK folders using [train_smali.py](file:///c:/Users/abinb/Downloads/DroidDetective-main/DroidDetective-main/scripts/train_smali.py).

### 3.6 Legacy Pre-Trained Model (`apk_malware.model`)
- **Compatibility:** [model_compat.py](file:///c:/Users/abinb/Downloads/DroidDetective-main/DroidDetective-main/android_detective/model_compat.py) provides `_CompatTreeWrapper` and `_SklearnCompatUnpickler` so the original `scikit-learn==1.0.2` 100-tree pickle (`330` permission features, `93.1%` accuracy) can still be loaded and executed cleanly under `scikit-learn==1.9.1` (adding `missing_go_to_left` to tree node dtypes and normalizing raw node sample counts).

---

## 4. Decision Logic: Soft Voting + Spyware Behavioral Guard

In [app.py](file:///c:/Users/abinb/Downloads/DroidDetective-main/DroidDetective-main/app.py), final classification combines:

1. **Soft Vote Ensemble Probability:**
   $$P_{\text{ensemble}} = \frac{P_{\text{RF}} + P_{\text{XGB}} + P_{\text{LGB}}}{3}$$
2. **Targeted Spyware / Trojan Behavioral Guard:**
   Older datasets like TUANDROMD associate `VIBRATE`, `URL.openConnection`, and `System.loadLibrary` with goodware, which can pull ML scores down on modern Trojans that also use those APIs. A deterministic guard checks for high-confidence spyware combinations (without triggering on benign apps like `LocalSend` or `YZMusic`):
   - `SMS` permissions (`READ_SMS`, `SEND_SMS`, `RECEIVE_SMS`, `WRITE_SMS`) + `INTERNET` (`+2` signals)
   - `SMS` + surveillance (`RECORD_AUDIO`, `CAMERA`, `ACCESS_FINE_LOCATION`) or persistence (`RECEIVE_BOOT_COMPLETED`, `REQUEST_INSTALL_PACKAGES`, `SYSTEM_ALERT_WINDOW`) (`+1` signal)
   - `REQUEST_INSTALL_PACKAGES` + persistence + `READ_PHONE_STATE`/`SMS` (`+1` signal)
   - High-severity DEX hits (`sms_send`, `dynamic_load`) paired with `SMS` or persistence (`+1` signal each)
   - When `trojan_signals >= 2`, the malware risk score is floored at $\min(0.96, 0.62 + 0.08 \times \text{signals})$.

---

## 5. Explainable AI (XAI) — Tree-Path Contributions

Implemented in [xai.py](file:///c:/Users/abinb/Downloads/DroidDetective-main/DroidDetective-main/android_detective/xai.py) (`explain_random_forest`):

1. For each of the 200 trees in the Random Forest, `decision_path(X)` traces the exact sequence of nodes visited from root `0` to the leaf.
2. At each internal node $u$ splitting on feature $f$ and moving to child $v$, the local probability shift is:
   $$\Delta_{u \to v} = P_{\text{malware}}(v) - P_{\text{malware}}(u)$$
3. Summing $\Delta$ per feature across all visited nodes and averaging across all 200 trees yields exact local contributions such that:
   $$P_{\text{base}} + \sum_{f} \text{contribution}(f) = P_{\text{RF}}(X)$$
4. Features with positive contributions are displayed as **Risk Drivers** (red), negative contributions as **Benign Drivers** (green), and `build_ai_summary()` synthesizes them with DEX/manifest warnings into a plain-English explanation.

---

## 6. Model Benchmarks (TUANDROMD · 4,464 Apps · 5-Fold CV)

Evaluated via [train_tuandromd.py](file:///c:/Users/abinb/Downloads/DroidDetective-main/DroidDetective-main/scripts/train_tuandromd.py) using an 80/20 stratified split and 5-fold Stratified Cross-Validation on the training split:

| Model | Test Accuracy | Precision | Recall | F1-Score | ROC-AUC | 5-Fold CV Accuracy |
|---|---:|---:|---:|---:|---:|---:|
| **Random Forest** | 99.89% | 99.86% | 100.00% | 99.93% | 1.0000 | 99.05% |
| **LightGBM** | 99.66% | 99.58% | 100.00% | 99.79% | 0.9999 | 98.80% |
| **XGBoost** | 99.22% | 99.58% | 99.44% | 99.51% | 0.9998 | 98.35% |
| **IsolationForest** | Unsupervised | — | — | — | — | Goodware outlier check |

### Top Weighted Features (TUANDROMD Random Forest)
1. `RECEIVE_BOOT_COMPLETED` (`14.51%`)
2. `Ljava/net/URL;->openConnection` (`10.66%`)
3. `GET_TASKS` (`8.10%`)
4. `Landroid/location/LocationManager;->getLastKnownLocation` (`6.44%`)
5. `KILL_BACKGROUND_PROCESSES` (`6.06%`)
6. `WAKE_LOCK` (`5.47%`)

---

## 7. Limitations & Future Scope
- **Domain Shift / Era Bias:** TUANDROMD reflects 2019–2021 Android apps and lacks newer permissions (e.g., `POST_NOTIFICATIONS`, `BLUETOOTH_CONNECT`, `FOREGROUND_SERVICE_MICROPHONE`).
- **Static Analysis Boundary:** Packed native `.so` payloads or dynamically downloaded DEX/C2 payloads are not executed; pairing this pipeline with a dynamic sandbox (e.g., CuckooDroid/Frida) is the natural next step.
- **Smali Payload Corpus:** `models/smali_payload.pkl` is currently bootstrapped on representative signatures and should be re-trained with `scripts/train_smali.py` when a large labeled APK corpus is available.
