"""Exact tree-path Explainable AI (XAI) for RandomForestClassifier predictions."""

import numpy as np


def explain_random_forest(model, feature_names: list[str], sample_df) -> dict:
    """Compute per-feature Saabas/tree-path contributions for a single sample."""
    X = sample_df.to_numpy(dtype=np.float64)
    n_features = len(feature_names)
    total_contribs = np.zeros(n_features, dtype=np.float64)
    base_probs = []

    for est in model.estimators_:
        tree = est.tree_
        # tree.value is normalized [p_benign, p_malware]
        root_prob = float(tree.value[0][0][1])
        base_probs.append(root_prob)

        node_indicator = est.decision_path(X)
        node_index = node_indicator.indices[node_indicator.indptr[0] : node_indicator.indptr[1]]

        for i in range(len(node_index) - 1):
            parent = int(node_index[i])
            child = int(node_index[i + 1])
            feat_idx = int(tree.feature[parent])
            if feat_idx >= 0:
                delta = float(tree.value[child][0][1] - tree.value[parent][0][1])
                total_contribs[feat_idx] += delta

    n_trees = max(1, len(model.estimators_))
    avg_contribs = total_contribs / n_trees
    base_rate = float(np.mean(base_probs)) if base_probs else 0.5

    row_vals = X[0]
    risk_drivers = []
    safe_drivers = []
    for idx, contrib in enumerate(avg_contribs):
        if abs(contrib) < 1e-4:
            continue
        item = {
            "feature": feature_names[idx],
            "value": int(row_vals[idx]) if float(row_vals[idx]).is_integer() else float(row_vals[idx]),
            "contribution": float(contrib),
        }
        if contrib > 0:
            risk_drivers.append(item)
        else:
            safe_drivers.append(item)

    risk_drivers.sort(key=lambda d: d["contribution"], reverse=True)
    safe_drivers.sort(key=lambda d: d["contribution"])

    return {
        "base_malware_rate": base_rate,
        "top_risk_drivers": risk_drivers[:6],
        "top_safe_drivers": safe_drivers[:6],
    }


def build_ai_summary(
    is_malware: bool,
    malware_prob: float,
    xai: dict,
    suspicious_apis: list[dict] | None = None,
    security_flags: dict | None = None,
) -> str:
    """Generate a concise human-readable explanation combining ML XAI + static findings."""
    verdict = "Malware" if is_malware else "Benign"
    conf = (malware_prob if is_malware else (1.0 - malware_prob)) * 100.0
    drivers = xai["top_risk_drivers"] if is_malware else xai["top_safe_drivers"]

    driver_phrases = []
    for d in drivers[:3]:
        name = d["feature"].replace("android.permission.", "")
        sign = "+" if d["contribution"] > 0 else ""
        driver_phrases.append(f"{name} ({sign}{d['contribution'] * 100:.1f}%)")

    summary = f"AI classified this target as {verdict} ({conf:.1f}% confidence)."
    if driver_phrases:
        summary += f" Primary model drivers: {', '.join(driver_phrases)}."

    if suspicious_apis:
        high_apis = [a["label"] for a in suspicious_apis if a.get("severity") == "high"]
        if high_apis:
            summary += f" Static DEX audit also flagged high-severity behaviors: {', '.join(high_apis)}."
        else:
            summary += f" Static DEX audit noted {len(suspicious_apis)} API pattern(s)."

    if security_flags and security_flags.get("debuggable"):
        summary += " Manifest warning: android:debuggable is enabled."

    return summary
