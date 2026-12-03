"""Multi-model AI ensemble (Random Forest, XGBoost, LightGBM) + IsolationForest anomaly detector."""

import os
import pickle

import numpy as np
import pandas as pd
from lightgbm import LGBMClassifier
from sklearn.ensemble import IsolationForest
from sklearn.metrics import accuracy_score, f1_score, roc_auc_score
from sklearn.model_selection import train_test_split
from xgboost import XGBClassifier


class EnsembleManager:
    """Manages supervised ensemble voting and unsupervised zero-day anomaly detection."""

    def __init__(self, rf_model, feature_cols: list[str], bundle_path: str):
        self.rf_model = rf_model
        self.feature_cols = feature_cols
        self.bundle_path = bundle_path
        self.xgb_model = None
        self.lgb_model = None
        self.iso_forest = None
        self.benchmarks = {}
        self._load_or_build_bundle()

    def _generate_distillation_dataset(self, n_samples: int = 1200, seed: int = 42):
        """Sample realistic permission profiles and label via the pre-trained Random Forest teacher."""
        rng = np.random.default_rng(seed)
        n_feats = len(self.feature_cols)
        importances = np.asarray(self.rf_model.feature_importances_, dtype=np.float64)
        perm_indices = [
            i for i, c in enumerate(self.feature_cols)
            if c not in ("other_permission", "num_of_permissions")
        ]
        other_idx = self.feature_cols.index("other_permission")
        num_idx = self.feature_cols.index("num_of_permissions")

        perm_weights = np.array([importances[i] + 1e-4 for i in perm_indices], dtype=np.float64)
        perm_probs = perm_weights / perm_weights.sum()

        X = np.zeros((n_samples, n_feats), dtype=np.float64)
        for row in range(n_samples):
            if row % 2 == 0:
                # Sparse benign-like permission profile
                k = int(rng.integers(1, 14))
                chosen = rng.choice(perm_indices, size=k, replace=False)
                X[row, chosen] = 1.0
                other_cnt = int(rng.integers(0, 4))
            else:
                # Denser / higher-risk permission profile
                k = int(rng.integers(5, 28))
                chosen = rng.choice(perm_indices, size=k, replace=False, p=perm_probs)
                X[row, chosen] = 1.0
                other_cnt = int(rng.integers(1, 12))

            X[row, other_idx] = other_cnt
            X[row, num_idx] = float(k + other_cnt)

        df = pd.DataFrame(X, columns=self.feature_cols)
        y = self.rf_model.predict(df).astype(int)
        return df, y

    def _load_or_build_bundle(self):
        if os.path.isfile(self.bundle_path):
            with open(self.bundle_path, "rb") as f:
                bundle = pickle.load(f)
            self.xgb_model = bundle["xgb_model"]
            self.lgb_model = bundle["lgb_model"]
            self.iso_forest = bundle["iso_forest"]
            self.benchmarks = bundle.get("benchmarks", {})
            return

        os.makedirs(os.path.dirname(self.bundle_path), exist_ok=True)
        X_df, y = self._generate_distillation_dataset()
        X_train, X_test, y_train, y_test = train_test_split(
            X_df, y, test_size=0.25, random_state=42, stratify=y
        )

        self.xgb_model = XGBClassifier(
            n_estimators=120,
            max_depth=6,
            learning_rate=0.08,
            subsample=0.9,
            colsample_bytree=0.8,
            eval_metric="logloss",
            random_state=42,
        )
        self.xgb_model.fit(X_train, y_train)

        self.lgb_model = LGBMClassifier(
            n_estimators=120,
            max_depth=8,
            learning_rate=0.08,
            random_state=42,
            verbose=-1,
        )
        self.lgb_model.fit(X_train, y_train)

        # Unsupervised anomaly detector trained on benign samples only
        benign_train = X_train[y_train == 0]
        self.iso_forest = IsolationForest(
            n_estimators=100,
            contamination=0.05,
            random_state=42,
        )
        self.iso_forest.fit(benign_train)

        def _eval(model):
            preds = model.predict(X_test)
            probs = model.predict_proba(X_test)[:, 1]
            return {
                "accuracy": float(accuracy_score(y_test, preds)),
                "f1": float(f1_score(y_test, preds, zero_division=0)),
                "roc_auc": float(roc_auc_score(y_test, probs)),
            }

        self.benchmarks = {
            "source": "Distilled from apk_malware.model (re-trainable via train_ensemble.py)",
            "models": {
                "Random Forest": _eval(self.rf_model),
                "XGBoost": _eval(self.xgb_model),
                "LightGBM": _eval(self.lgb_model),
            },
        }

        with open(self.bundle_path, "wb") as f:
            pickle.dump(
                {
                    "xgb_model": self.xgb_model,
                    "lgb_model": self.lgb_model,
                    "iso_forest": self.iso_forest,
                    "benchmarks": self.benchmarks,
                },
                f,
            )

    def predict_all(self, sample_df: pd.DataFrame) -> dict:
        """Run all 3 supervised models + soft-voting ensemble + IsolationForest anomaly check."""
        rf_prob = float(self.rf_model.predict_proba(sample_df)[0][1])
        xgb_prob = float(self.xgb_model.predict_proba(sample_df)[0][1])
        lgb_prob = float(self.lgb_model.predict_proba(sample_df)[0][1])

        votes = [
            {"name": "Random Forest", "malware_probability": rf_prob, "is_malware": rf_prob >= 0.5},
            {"name": "XGBoost", "malware_probability": xgb_prob, "is_malware": xgb_prob >= 0.5},
            {"name": "LightGBM", "malware_probability": lgb_prob, "is_malware": lgb_prob >= 0.5},
        ]

        ensemble_prob = float((rf_prob + xgb_prob + lgb_prob) / 3.0)
        malware_votes = sum(1 for v in votes if v["is_malware"])
        agreement = max(malware_votes, len(votes) - malware_votes)

        iso_pred = int(self.iso_forest.predict(sample_df)[0])
        iso_score = float(self.iso_forest.decision_function(sample_df)[0])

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
