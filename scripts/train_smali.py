"""Train the local Smali/DEX payload classifier on folders of malware and benign APKs."""

import argparse
import os
import pickle

from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics import accuracy_score, f1_score, roc_auc_score
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline

from android_detective.smali_analyzer import extract_smali_profile


def _collect_apks(folder: str, label: int):
    docs, labels = [], []
    for root, _, files in os.walk(folder):
        for fname in files:
            if not fname.lower().endswith(".apk"):
                continue
            path = os.path.join(root, fname)
            try:
                prof = extract_smali_profile(path)
                docs.append(prof["token_document"])
                labels.append(label)
            except Exception as exc:
                print(f"Skipping {fname}: {exc}")
    return docs, labels


def train_smali(malware_dir: str, normal_dir: str, out_path: str = "models/smali_payload.pkl"):
    mal_docs, mal_y = _collect_apks(malware_dir, 1)
    norm_docs, norm_y = _collect_apks(normal_dir, 0)
    X = mal_docs + norm_docs
    y = mal_y + norm_y

    if len(X) < 10:
        raise ValueError("Need at least 10 APKs across malware and normal folders to train.")

    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42, stratify=y)
    pipe = Pipeline(
        [
            ("tfidf", TfidfVectorizer(token_pattern=r"[^\s]+", ngram_range=(1, 2), max_features=3000)),
            ("clf", RandomForestClassifier(n_estimators=150, random_state=42)),
        ]
    )
    pipe.fit(X_train, y_train)
    preds = pipe.predict(X_test)
    probs = pipe.predict_proba(X_test)[:, 1]
    print(
        f"Smali Payload Model | Acc: {accuracy_score(y_test, preds):.4f} | "
        f"F1: {f1_score(y_test, preds, zero_division=0):.4f} | AUC: {roc_auc_score(y_test, probs):.4f}"
    )

    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    with open(out_path, "wb") as f:
        pickle.dump({"pipeline": pipe, "source": f"Trained on {len(X)} APKs"}, f)
    print(f"Saved {out_path}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Train Smali/DEX payload classifier on APK folders.")
    parser.add_argument("--malware-dir", required=True, help="Folder of malware .apk files")
    parser.add_argument("--normal-dir", required=True, help="Folder of benign .apk files")
    args = parser.parse_args()
    train_smali(args.malware_dir, args.normal_dir)
