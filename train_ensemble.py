"""Train and benchmark Random Forest, XGBoost, LightGBM, and IsolationForest on a CSV dataset."""

import argparse
import os
import pickle
from datetime import datetime

import pandas as pd
from lightgbm import LGBMClassifier
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score, roc_auc_score
from sklearn.model_selection import StratifiedKFold, cross_val_score, train_test_split
from xgboost import XGBClassifier

from DroidDetective import APK_Analyser


def train_from_csv(csv_path: str, label_col: str = "is_malware", output_dir: str = "models"):
    df = pd.read_csv(csv_path)
    feature_cols = APK_Analyser.colums[:-1]

    # Align columns to the 330-feature schema (missing columns default to 0)
    X = pd.DataFrame(0, index=df.index, columns=feature_cols, dtype=float)
    for col in feature_cols:
        if col in df.columns:
            X[col] = pd.to_numeric(df[col], errors="coerce").fillna(0.0)

    y = pd.to_numeric(df[label_col], errors="coerce").fillna(0).astype(int)
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    rf = RandomForestClassifier(n_estimators=150, max_depth=50, random_state=42)
    xgb = XGBClassifier(
        n_estimators=150,
        max_depth=6,
        learning_rate=0.08,
        subsample=0.9,
        colsample_bytree=0.8,
        eval_metric="logloss",
        random_state=42,
    )
    lgb = LGBMClassifier(n_estimators=150, max_depth=8, learning_rate=0.08, random_state=42, verbose=-1)

    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
    benchmarks = {}
    for name, clf in [("Random Forest", rf), ("XGBoost", xgb), ("LightGBM", lgb)]:
        cv_acc = cross_val_score(clf, X_train, y_train, cv=cv, scoring="accuracy").mean()
        clf.fit(X_train, y_train)
        preds = clf.predict(X_test)
        probs = clf.predict_proba(X_test)[:, 1]
        benchmarks[name] = {
            "accuracy": float(accuracy_score(y_test, preds)),
            "precision": float(precision_score(y_test, preds, zero_division=0)),
            "recall": float(recall_score(y_test, preds, zero_division=0)),
            "f1": float(f1_score(y_test, preds, zero_division=0)),
            "roc_auc": float(roc_auc_score(y_test, probs)),
            "cv5_accuracy": float(cv_acc),
        }
        print(f"{name:15s} | Acc: {benchmarks[name]['accuracy']:.4f} | F1: {benchmarks[name]['f1']:.4f} | AUC: {benchmarks[name]['roc_auc']:.4f} | CV5: {cv_acc:.4f}")

    iso = IsolationForest(n_estimators=100, contamination=0.05, random_state=42)
    iso.fit(X_train[y_train == 0])

    os.makedirs(output_dir, exist_ok=True)
    with open(os.path.join(output_dir, "ensemble_bundle.pkl"), "wb") as f:
        pickle.dump(
            {
                "xgb_model": xgb,
                "lgb_model": lgb,
                "iso_forest": iso,
                "benchmarks": {"source": f"Trained on {os.path.basename(csv_path)}", "models": benchmarks},
            },
            f,
        )

    rf_stats = benchmarks["Random Forest"]
    with open("apk_malware.model", "wb") as f:
        pickle.dump(
            {
                "model": rf,
                "original_name": "model",
                "creation_date": datetime.today().strftime("%Y-%m-%d"),
                "accuracy": rf_stats["accuracy"],
                "recall": rf_stats["recall"],
                "precision": rf_stats["precision"],
                "f1": rf_stats["f1"],
            },
            f,
        )
    print("Saved apk_malware.model and models/ensemble_bundle.pkl")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Train Android Detective 4-model AI ensemble.")
    parser.add_argument("--csv", required=True, help="Path to labeled permission CSV dataset")
    parser.add_argument("--label", default="is_malware", help="Target label column name (0=benign, 1=malware)")
    args = parser.parse_args()
    train_from_csv(args.csv, label_col=args.label)
