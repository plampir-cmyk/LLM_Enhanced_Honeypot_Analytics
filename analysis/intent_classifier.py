"""Optional Task A: a small supervised intent classifier.

We already compute six behavioural features per session in analyze.py. Here we
ask a different question: given only those features, can a small supervised model
recover the *intent* of the session, where the intent is the kind of goal the
attacker was pursuing? The playbook that produced each session is our ground-truth
intent label, so this is an ordinary supervised classification problem on top of
the existing feature table.

Intent classes (six), mapped from the seven playbooks:

    recon-shallow         -> recon/orientation
    honeypot-fingerprint  -> recon/orientation   (a probing/orientation behaviour)
    config-discovery      -> config-discovery
    credential-search     -> credential-search
    privesc-probe         -> privilege-escalation
    data-staging          -> data-staging
    enumeration-deep      -> enumeration

We classify the RICH-profile sessions only, because those are the sessions where
the behavioural features actually carry intent signal (on the minimal box almost
every cat fails, so the features collapse toward each other regardless of intent).

Features: dwell_seconds, n_commands, command_diversity, artefacts_touched,
max_path_depth, cat_count (the same six used elsewhere).

With ~15 rich sessions this is a deliberately small-N study, so we do not trust a
single train/test split. We run stratified leave-one-out / k-fold cross-validation
and report accuracy, a per-class precision/recall table and a confusion matrix,
and we are explicit in the report about what such a tiny sample can and cannot
support.

Outputs:
    analysis/out/intent_classifier_report.json   metrics + confusion matrix + honesty note
    analysis/out/intent_confusion_matrix.csv      confusion matrix as CSV
    analysis/out/figures/intent_confusion_matrix.png   confusion-matrix heatmap (if matplotlib)

Falls back to a pure-stdlib nearest-centroid classifier with the same
cross-validation protocol when scikit-learn is unavailable, so the script always
produces real numbers.

Run:  python analysis/intent_classifier.py
"""

import csv
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
OUT = os.path.join(HERE, "out")
FIG = os.path.join(OUT, "figures")
METRICS_CSV = os.path.join(OUT, "session_metrics.csv")

SEED = 42

FEATURES = ["dwell_seconds", "n_commands", "command_diversity",
            "artefacts_touched", "max_path_depth", "cat_count"]

# Seven playbooks folded onto six intent classes.
PLAYBOOK_TO_INTENT = {
    "recon-shallow": "recon/orientation",
    "honeypot-fingerprint": "recon/orientation",
    "config-discovery": "config-discovery",
    "credential-search": "credential-search",
    "privesc-probe": "privilege-escalation",
    "data-staging": "data-staging",
    "enumeration-deep": "enumeration",
}

INTENT_ORDER = [
    "recon/orientation",
    "config-discovery",
    "credential-search",
    "privilege-escalation",
    "data-staging",
    "enumeration",
]


def load_rich_sessions():
    """Read the per-session feature table and keep the rich-profile rows."""
    if not os.path.isfile(METRICS_CSV):
        print(f"no feature table at {METRICS_CSV}; run analyze.py first",
              file=sys.stderr)
        return None
    rows = []
    with open(METRICS_CSV, encoding="utf-8") as fh:
        for r in csv.DictReader(fh):
            if r.get("profile") != "rich":
                continue
            playbook = r.get("playbook", "")
            intent = PLAYBOOK_TO_INTENT.get(playbook)
            if intent is None:
                continue
            feats = [float(r[f]) for f in FEATURES]
            rows.append({"features": feats, "intent": intent,
                         "playbook": playbook,
                         "session_id": r.get("session_id", "")})
    return rows


# ---------------------------------------------------------------------------
# Confusion matrix + per-class precision/recall (backend-independent helpers)
# ---------------------------------------------------------------------------
def confusion_and_prf(y_true, y_pred, labels):
    idx = {lab: i for i, lab in enumerate(labels)}
    n = len(labels)
    cm = [[0] * n for _ in range(n)]
    for t, p in zip(y_true, y_pred):
        cm[idx[t]][idx[p]] += 1

    per_class = {}
    for i, lab in enumerate(labels):
        tp = cm[i][i]
        fp = sum(cm[r][i] for r in range(n)) - tp
        fn = sum(cm[i]) - tp
        support = sum(cm[i])
        precision = tp / (tp + fp) if (tp + fp) else 0.0
        recall = tp / (tp + fn) if (tp + fn) else 0.0
        f1 = (2 * precision * recall / (precision + recall)
              if (precision + recall) else 0.0)
        per_class[lab] = {
            "precision": round(precision, 3),
            "recall": round(recall, 3),
            "f1": round(f1, 3),
            "support": support,
        }
    correct = sum(cm[i][i] for i in range(n))
    total = sum(sum(row) for row in cm)
    accuracy = round(correct / total, 4) if total else 0.0
    return cm, per_class, accuracy


def write_confusion_csv(cm, labels):
    with open(os.path.join(OUT, "intent_confusion_matrix.csv"),
              "w", encoding="utf-8", newline="\n") as fh:
        w = csv.writer(fh, lineterminator="\n")
        w.writerow(["true\\pred"] + labels)
        for i, lab in enumerate(labels):
            w.writerow([lab] + cm[i])


def plot_confusion(cm, labels):
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except Exception:
        return False
    import numpy as np
    os.makedirs(FIG, exist_ok=True)
    arr = np.array(cm, dtype=float)
    fig, ax = plt.subplots(figsize=(6.5, 5.5))
    im = ax.imshow(arr, cmap="Blues")
    ax.set_xticks(range(len(labels)))
    ax.set_yticks(range(len(labels)))
    ax.set_xticklabels(labels, rotation=40, ha="right", fontsize=8)
    ax.set_yticklabels(labels, fontsize=8)
    ax.set_xlabel("predicted intent")
    ax.set_ylabel("true intent")
    ax.set_title("Intent classifier confusion matrix (LOOCV)")
    for i in range(len(labels)):
        for j in range(len(labels)):
            v = int(arr[i, j])
            ax.text(j, i, str(v), ha="center", va="center",
                    color="white" if v > arr.max() / 2 else "black", fontsize=9)
    fig.colorbar(im, ax=ax, fraction=0.046, pad=0.04, label="sessions")
    fig.tight_layout()
    fig.savefig(os.path.join(FIG, "intent_confusion_matrix.png"), dpi=120)
    plt.close(fig)
    return True


# ---------------------------------------------------------------------------
# scikit-learn backend
# ---------------------------------------------------------------------------
def run_sklearn(rows):
    import numpy as np
    from sklearn.ensemble import RandomForestClassifier
    from sklearn.linear_model import LogisticRegression
    from sklearn.model_selection import LeaveOneOut, StratifiedKFold, cross_val_predict
    from sklearn.pipeline import make_pipeline
    from sklearn.preprocessing import StandardScaler

    X = np.array([r["features"] for r in rows], dtype=float)
    y = np.array([r["intent"] for r in rows])
    labels = [lab for lab in INTENT_ORDER if lab in set(y)]

    # The model is small on purpose: a logistic-regression baseline plus a small
    # random forest. We keep both and report whichever the protocol scores.
    models = {
        "logistic_regression": make_pipeline(
            StandardScaler(),
            LogisticRegression(max_iter=2000, random_state=SEED)),
        "random_forest": RandomForestClassifier(
            n_estimators=200, max_depth=4, random_state=SEED),
    }

    # Smallest class count decides whether stratified k-fold is even possible.
    from collections import Counter
    counts = Counter(y)
    min_class = min(counts.values())

    results = {}
    for name, model in models.items():
        # Leave-one-out is the honest protocol at this sample size.
        loo = LeaveOneOut()
        y_pred_loo = cross_val_predict(model, X, y, cv=loo)
        cm, prf, acc = confusion_and_prf(list(y), list(y_pred_loo), labels)
        entry = {"loocv_accuracy": acc, "per_class": prf}
        # Add stratified k-fold only when each class has enough members.
        if min_class >= 2:
            k = min(min_class, 5)
            skf = StratifiedKFold(n_splits=k, shuffle=True, random_state=SEED)
            y_pred_skf = cross_val_predict(model, X, y, cv=skf)
            _, _, acc_skf = confusion_and_prf(list(y), list(y_pred_skf), labels)
            entry["stratified_%dfold_accuracy" % k] = acc_skf
        results[name] = {"entry": entry, "cm": cm, "labels": labels,
                         "y_pred": list(y_pred_loo)}

    # Pick the better model by LOOCV accuracy for the headline confusion matrix.
    best = max(results, key=lambda m: results[m]["entry"]["loocv_accuracy"])
    return results, best, labels, list(y)


# ---------------------------------------------------------------------------
# Pure-stdlib backend: nearest-centroid with z-scored features, LOOCV
# ---------------------------------------------------------------------------
def run_stdlib(rows):
    import math

    X = [r["features"] for r in rows]
    y = [r["intent"] for r in rows]
    labels = [lab for lab in INTENT_ORDER if lab in set(y)]
    n = len(X)
    d = len(FEATURES)

    def zscore(train_X):
        means = [sum(col) / len(col) for col in zip(*train_X)]
        sds = []
        for j in range(d):
            col = [row[j] for row in train_X]
            var = sum((v - means[j]) ** 2 for v in col) / len(col)
            sds.append(math.sqrt(var) if var > 1e-12 else 1.0)
        return means, sds

    def apply_z(row, means, sds):
        return [(row[j] - means[j]) / sds[j] for j in range(d)]

    y_pred = []
    for i in range(n):
        train_X = [X[j] for j in range(n) if j != i]
        train_y = [y[j] for j in range(n) if j != i]
        means, sds = zscore(train_X)
        ztrain = [apply_z(r, means, sds) for r in train_X]
        # class centroids
        cent = {}
        for lab in set(train_y):
            members = [ztrain[k] for k in range(len(train_y)) if train_y[k] == lab]
            cent[lab] = [sum(c) / len(members) for c in zip(*members)]
        zq = apply_z(X[i], means, sds)
        best_lab, best_dist = None, float("inf")
        for lab, c in cent.items():
            dist = sum((zq[j] - c[j]) ** 2 for j in range(d))
            if dist < best_dist:
                best_dist, best_lab = dist, lab
        y_pred.append(best_lab)

    cm, prf, acc = confusion_and_prf(y, y_pred, labels)
    results = {
        "nearest_centroid": {
            "entry": {"loocv_accuracy": acc, "per_class": prf},
            "cm": cm, "labels": labels, "y_pred": y_pred,
        }
    }
    return results, "nearest_centroid", labels, y


# ---------------------------------------------------------------------------
def main():
    os.makedirs(OUT, exist_ok=True)
    rows = load_rich_sessions()
    if not rows:
        print("no rich sessions to classify", file=sys.stderr)
        return 2

    try:
        import numpy  # noqa: F401
        import sklearn  # noqa: F401
        results, best, labels, y_true = run_sklearn(rows)
        backend = "scikit-learn (logistic regression + random forest, LOOCV + stratified k-fold)"
    except Exception as exc:
        print(f"[intent] scikit-learn unavailable ({exc}); using stdlib "
              "nearest-centroid fallback")
        results, best, labels, y_true = run_stdlib(rows)
        backend = "pure-stdlib nearest-centroid (z-scored features, LOOCV)"

    best_res = results[best]
    cm = best_res["cm"]
    write_confusion_csv(cm, labels)
    have_fig = plot_confusion(cm, labels)

    from collections import Counter
    class_counts = dict(Counter(r["intent"] for r in rows))

    report = {
        "task": "Optional Task A: supervised intent classifier",
        "backend": backend,
        "random_seed": SEED,
        "n_sessions": len(rows),
        "profile": "rich (deception-on sessions only)",
        "features": FEATURES,
        "intent_classes": labels,
        "playbook_to_intent": PLAYBOOK_TO_INTENT,
        "class_support": class_counts,
        "best_model": best,
        "models": {name: results[name]["entry"] for name in results},
        "confusion_matrix": {
            "labels": labels,
            "rows_are_true_cols_are_pred": cm,
        },
        "small_n_caveat": (
            "This is a small-N study: " + str(len(rows)) + " rich sessions across "
            + str(len(labels)) + " intent classes, several classes with only 2 "
            "members. Accuracy is reported under leave-one-out cross-validation, "
            "which is the honest protocol at this size, but the result describes "
            "this controlled, scripted corpus only and should not be read as a "
            "generalisation to real attacker traffic. The behavioural features "
            "separate scripted intents well precisely because the playbooks are "
            "deterministic; a noisier real-world stream would be harder."),
        "figures": (["intent_confusion_matrix.png"] if have_fig else []),
    }

    out_json = os.path.join(OUT, "intent_classifier_report.json")
    with open(out_json, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(report, fh, indent=2)
        fh.write("\n")

    # Console headline.
    print("=== intent classifier (Task A) ===")
    print(f"backend        : {backend}")
    print(f"rich sessions  : {len(rows)} across {len(labels)} intent classes")
    print(f"class support  : {class_counts}")
    print(f"best model     : {best}")
    for name in results:
        e = results[name]["entry"]
        extra = "".join(f"  {k}={v}" for k, v in e.items()
                        if k.endswith("fold_accuracy"))
        print(f"  {name:22s} LOOCV acc={e['loocv_accuracy']}{extra}")
    print("per-class (best model):")
    for lab in labels:
        p = best_res["entry"]["per_class"][lab]
        print(f"  {lab:22s} P={p['precision']:.2f} R={p['recall']:.2f} "
              f"F1={p['f1']:.2f} (n={p['support']})")
    print(f"outputs -> {out_json}")
    print(f"           {os.path.join(OUT, 'intent_confusion_matrix.csv')}")
    if have_fig:
        print(f"           {os.path.join(FIG, 'intent_confusion_matrix.png')}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
