"""Train Random Forest, XGBoost, LightGBM, and IsolationForest on TUANDROMD.csv (4,464 real apps)."""

import os
import pickle
from datetime import datetime

import pandas as pd
from lightgbm import LGBMClassifier
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score, roc_auc_score
from sklearn.model_selection import StratifiedKFold, cross_val_score, train_test_split
from xgboost import XGBClassifier


def train_tuandromd(csv_path: str = "data/TUANDROMD.csv", out_path: str = "models/tuandromd_ensemble.pkl"):
    df = pd.read_csv(csv_path).dropna(subset=["Label"]).copy()
    feature_cols = [c for c in df.columns if c != "Label"]
    X = df[feature_cols].apply(pd.to_numeric, errors="coerce").fillna(0.0)
    y = (df["Label"].astype(str).str.strip().str.lower() == "malware").astype(int)

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    neg_count = int((y_train == 0).sum())
    pos_count = int((y_train == 1).sum())
    scale_pos = neg_count / max(1, pos_count)

    rf = RandomForestClassifier(
        n_estimators=200, max_depth=30, class_weight="balanced", random_state=42, n_jobs=-1
    )
    xgb = XGBClassifier(
        n_estimators=200,
        max_depth=6,
        learning_rate=0.08,
        subsample=0.9,
        colsample_bytree=0.8,
        scale_pos_weight=scale_pos,
        eval_metric="logloss",
        random_state=42,
    )
    lgb = LGBMClassifier(
        n_estimators=200,
        max_depth=10,
        learning_rate=0.08,
        class_weight="balanced",
        random_state=42,
        verbose=-1,
    )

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
        print(
            f"{name:15s} | Acc: {benchmarks[name]['accuracy']:.4f} | "
            f"Prec: {benchmarks[name]['precision']:.4f} | Rec: {benchmarks[name]['recall']:.4f} | "
            f"F1: {benchmarks[name]['f1']:.4f} | AUC: {benchmarks[name]['roc_auc']:.4f} | CV5: {cv_acc:.4f}"
        )

    iso = IsolationForest(n_estimators=150, contamination=0.05, random_state=42)
    iso.fit(X_train[y_train == 0])

    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    with open(out_path, "wb") as f:
        pickle.dump(
            {
                "rf_model": rf,
                "xgb_model": xgb,
                "lgb_model": lgb,
                "iso_forest": iso,
                "feature_cols": feature_cols,
                "creation_date": datetime.today().strftime("%Y-%m-%d"),
                "dataset": "TUANDROMD (4,464 Android apps · 241 permission + Smali API features)",
                "benchmarks": {
                    "source": "Trained on TUANDROMD (4,464 real Android apps, 5-fold CV)",
                    "models": benchmarks,
                },
            },
            f,
        )
    print(f"Saved {out_path}")


if __name__ == "__main__":
    train_tuandromd()
