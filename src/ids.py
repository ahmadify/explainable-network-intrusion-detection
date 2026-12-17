"""Reproducible, offline binary intrusion detection on the UNSW-NB15 benchmark.

Only labeled benchmark records are read. This is a defensive research prototype,
not a live network monitoring or penetration-testing tool.
"""
# SECTION: Imports and reproducibility
from __future__ import annotations

import hashlib
import json
import platform
import urllib.request
from pathlib import Path

import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import sklearn
from sklearn.calibration import calibration_curve
from sklearn.compose import ColumnTransformer
from sklearn.dummy import DummyClassifier
from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.metrics import (
    accuracy_score, average_precision_score, balanced_accuracy_score,
    brier_score_loss, confusion_matrix, ConfusionMatrixDisplay, f1_score,
    precision_recall_curve, precision_score, recall_score, roc_auc_score,
    roc_curve,
)
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder
from sklearn.tree import DecisionTreeClassifier

SEED = 42
FPR_BUDGET = 0.05
CAT = ["proto", "service", "state"]
META = ["id", "attack_cat", "label"]
FEATURES = [
    "dur", "proto", "service", "state", "spkts", "dpkts", "sbytes", "dbytes",
    "rate", "sttl", "dttl", "sload", "dload", "sloss", "dloss", "sinpkt",
    "dinpkt", "sjit", "djit", "swin", "stcpb", "dtcpb", "dwin", "tcprtt",
    "synack", "ackdat", "smean", "dmean", "trans_depth", "response_body_len",
    "ct_srv_src", "ct_state_ttl", "ct_dst_ltm", "ct_src_dport_ltm",
    "ct_dst_sport_ltm", "ct_dst_src_ltm", "is_ftp_login", "ct_ftp_cmd",
    "ct_flw_http_mthd", "ct_src_ltm", "ct_srv_dst", "is_sm_ips_ports",
]
NUM = [c for c in FEATURES if c not in CAT]
MIRROR = (
    "https://raw.githubusercontent.com/Sambhram-Gaonkar/IDNResearch/"
    "d9901df38911adfe4904ae7d6e4ab7c4dd0bf74f/data/"
)
FILES = {
    "train": {
        "name": "UNSW_NB15_training-set.csv", "rows": 175341,
        "sha256": "0ebd9eb06d53ae223fbe7948737985e851e00e9c20140508d653de4b1655fdd6",
    },
    "test": {
        "name": "UNSW_NB15_testing-set.csv", "rows": 82332,
        "sha256": "7ec02e7e44d72bd265716b33fda0c7f2188b658e3a4ae1aa2c4b306134cd818c",
    },
}

# SECTION: Dataset access and validation
def sha256(path):
    h = hashlib.sha256()
    with Path(path).open("rb") as f:
        while chunk := f.read(1024 * 1024):
            h.update(chunk)
    return h.hexdigest()


def ensure_data(data_dir):
    """Download the pinned CSV files; never silently accept altered data."""
    data_dir = Path(data_dir)
    data_dir.mkdir(parents=True, exist_ok=True)
    paths = {}
    for split, info in FILES.items():
        path = data_dir / info["name"]
        if not path.exists():
            tmp = path.with_suffix(".csv.part")
            try:
                print(f"Downloading {info['name']} ...", flush=True)
                with urllib.request.urlopen(MIRROR + info["name"], timeout=120) as response:
                    with tmp.open("wb") as f:
                        while chunk := response.read(1024 * 1024):
                            f.write(chunk)
                if sha256(tmp) != info["sha256"]:
                    raise ValueError(f"Unexpected SHA-256: {info['name']}")
                tmp.replace(path)
            finally:
                if tmp.exists():
                    tmp.unlink()
        if sha256(path) != info["sha256"]:
            raise ValueError(f"Unexpected SHA-256: {path}. Replace with the pinned CSV.")
        paths[split] = path
    return paths


def validate_frame(df, expected_rows=None):
    expected = set(FEATURES + META)
    if df.columns.duplicated().any() or set(df.columns) != expected:
        raise ValueError("Unexpected dataset schema.")
    if expected_rows is not None and len(df) != expected_rows:
        raise ValueError("Unexpected dataset row count.")
    if df["label"].isna().any() or not set(df["label"].unique()) == {0, 1}:
        raise ValueError("Expected two nonmissing labels, 0 and 1.")
    if df["attack_cat"].isna().any():
        raise ValueError("Missing attack-category metadata.")
    if not (df["attack_cat"].str.strip().str.lower().eq("normal") ==
            df["label"].eq(0)).all():
        raise ValueError("Attack category and binary label disagree.")
    if df["id"].isna().any() or not df["id"].is_unique:
        raise ValueError("Expected unique, nonmissing row IDs within each split.")
    for col in NUM:
        if not pd.api.types.is_numeric_dtype(df[col]):
            raise ValueError(f"Expected numeric feature: {col}")
        if np.isinf(df[col].to_numpy(dtype=float)).any():
            raise ValueError(f"Infinite value in {col}")
    return df


def load_data(data_dir):
    paths = ensure_data(data_dir)
    frames = {}
    for split, path in paths.items():
        frames[split] = validate_frame(pd.read_csv(path), FILES[split]["rows"])
    return frames["train"], frames["test"]


def feature_frame(df):
    """Explicit allowlist: no label, attack category, or row ID."""
    return df.loc[:, FEATURES].copy()


def hashes(X):
    """Deterministic 64-bit fingerprints over the 42 ordered features.

    Used only to group exact repeated feature vectors; hash collision is
    theoretically possible. Same schema/dtypes are enforced by CSV parsing.
    """
    return pd.util.hash_pandas_object(X.loc[:, FEATURES], index=False).to_numpy()


def describe_dataset(train, test):
    return pd.DataFrame([
        {"partition": split, "rows": len(df), "benign": int((df.label == 0).sum()),
         "attack": int((df.label == 1).sum()),
         "attack_fraction": float(df.label.mean()),
         "missing_feature_values": int(feature_frame(df).isna().sum().sum()),
         "duplicate_feature_rows": int(feature_frame(df).duplicated().sum())}
        for split, df in [("official_train", train), ("official_test", test)]
    ])


# SECTION: Leakage-aware validation and model definitions
def prepare_splits(train, test):
    X_all, y_all = feature_frame(train), train["label"].astype(int)
    train_groups = hashes(X_all)
    splitter = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=SEED)
    fit_index, val_index = next(splitter.split(X_all, y_all, groups=train_groups))
    fit_groups, val_groups = train_groups[fit_index], train_groups[val_index]
    if np.intersect1d(fit_groups, val_groups).size:
        raise AssertionError("Feature-vector overlap across fit and validation.")
    X_fit, X_val = X_all.iloc[fit_index], X_all.iloc[val_index]
    y_fit, y_val = y_all.iloc[fit_index], y_all.iloc[val_index]
    X_test, y_test = feature_frame(test), test["label"].astype(int)
    test_groups = hashes(X_test)
    unseen_mask = ~np.isin(test_groups, np.unique(train_groups))
    if min(y_fit.nunique(), y_val.nunique(), y_test.nunique()) != 2:
        raise ValueError("Each split must contain both classes.")
    if y_test.iloc[np.flatnonzero(unseen_mask)].nunique() != 2:
        raise ValueError("The overlap-excluded test subset must contain both classes.")
    return {
        "X_fit": X_fit, "y_fit": y_fit, "X_val": X_val, "y_val": y_val,
        "X_test": X_test, "y_test": y_test, "unseen_mask": unseen_mask,
        "split_summary": {
            "fit_rows": len(X_fit), "validation_rows": len(X_val),
            "fit_attack_fraction": float(y_fit.mean()),
            "validation_attack_fraction": float(y_val.mean()),
            "fit_validation_overlap_fingerprints": 0,
            "official_test_rows": len(X_test),
            "test_rows_seen_in_official_train": int((~unseen_mask).sum()),
            "test_rows_not_seen_in_official_train": int(unseen_mask.sum()),
            "unique_fit_fingerprints": int(len(np.unique(fit_groups))),
            "unique_validation_fingerprints": int(len(np.unique(val_groups))),
        },
    }


def preprocessor():
    numeric = SimpleImputer(strategy="median")
    categorical = Pipeline([
        ("impute", SimpleImputer(strategy="most_frequent")),
        ("onehot", OneHotEncoder(handle_unknown="ignore", sparse_output=False,
                                 dtype=np.float32)),
    ])
    return ColumnTransformer([("num", numeric, NUM), ("cat", categorical, CAT)],
                             remainder="drop")


def make_models(n_jobs=4):
    """Fixed, modest model configurations chosen before test evaluation."""
    classifiers = {
        "Prior baseline": DummyClassifier(strategy="prior"),
        "Decision tree": DecisionTreeClassifier(
            max_depth=12, min_samples_leaf=10, random_state=SEED),
        "Random forest": RandomForestClassifier(
            n_estimators=100, max_depth=15, min_samples_leaf=5,
            max_features="sqrt", n_jobs=n_jobs, random_state=SEED),
    }
    return {name: Pipeline([("preprocess", preprocessor()), ("model", model)])
            for name, model in classifiers.items()}


def attack_probability(model, X):
    classes = model.named_steps["model"].classes_
    pos = int(np.flatnonzero(classes == 1)[0])
    return model.predict_proba(X)[:, pos]


# SECTION: Metrics and a validation-only alert policy
def binary_metrics(y, probability, threshold=0.5):
    y = np.asarray(y, dtype=int)
    p = np.asarray(probability, dtype=float)
    if y.shape != p.shape or not np.isfinite(p).all() or (p < 0).any() or (p > 1).any():
        raise ValueError("Invalid probabilities or shapes.")
    pred = (p >= threshold).astype(int)
    tn, fp, fn, tp = confusion_matrix(y, pred, labels=[0, 1]).ravel()
    return {
        "rows": int(len(y)), "threshold": float(threshold),
        "accuracy": float(accuracy_score(y, pred)),
        "balanced_accuracy": float(balanced_accuracy_score(y, pred)),
        "precision": float(precision_score(y, pred, zero_division=0)),
        "recall": float(recall_score(y, pred, zero_division=0)),
        "f1": float(f1_score(y, pred, zero_division=0)),
        "false_positive_rate": float(fp / (fp + tn)) if fp + tn else None,
        "false_negative_rate": float(fn / (fn + tp)) if fn + tp else None,
        "average_precision": float(average_precision_score(y, p)),
        "roc_auc": float(roc_auc_score(y, p)),
        "brier_score": float(brier_score_loss(y, p)),
        "tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp),
    }


def select_threshold(y, probability, budget=FPR_BUDGET):
    """Maximize validation recall subject to the allowed false-positive rate.

    If tied, prefer lower FPR, then higher threshold. No test labels are used.
    An infinite ROC threshold (no alerts) is represented by a finite value just
    above 1, to make the no-alert policy serializable.
    """
    if not 0 <= budget <= 1:
        raise ValueError("FPR budget must be between 0 and 1.")
    fpr, tpr, thresholds = roc_curve(y, probability, drop_intermediate=False)
    feasible = np.flatnonzero(fpr <= budget + 1e-12)
    if not len(feasible):
        raise AssertionError("Expected the no-alert ROC operating point.")
    best_idx = min(feasible, key=lambda i: (-tpr[i], fpr[i], -thresholds[i]))
    threshold = float(thresholds[best_idx])
    if not np.isfinite(threshold):
        threshold = float(np.nextafter(1.0, np.inf))
    return threshold


def train_and_select(splits, n_jobs=4):
    models = make_models(n_jobs=n_jobs)
    records = []
    val_probabilities = {}
    for name, model in models.items():
        print(f"Fitting {name} ...", flush=True)
        model.fit(splits["X_fit"], splits["y_fit"])
        p = attack_probability(model, splits["X_val"])
        val_probabilities[name] = p
        records.append({"model": name, **binary_metrics(splits["y_val"], p)})
    validation = pd.DataFrame(records).sort_values(
        ["average_precision", "model"], ascending=[False, True]).reset_index(drop=True)
    # Select only from learned models; baseline is a reference, not a candidate.
    learned = validation.loc[validation["model"] != "Prior baseline"]
    selected = str(learned.iloc[0]["model"])
    threshold = select_threshold(splits["y_val"], val_probabilities[selected])
    val_policy = binary_metrics(splits["y_val"], val_probabilities[selected], threshold)
    if val_policy["false_positive_rate"] > FPR_BUDGET + 1e-10:
        raise AssertionError("Threshold exceeds the validation FPR budget.")
    return models, validation, selected, threshold, val_policy


# SECTION: Final benchmark evaluation and figures
def evaluate_test(models, splits, selected, policy_threshold):
    y = splits["y_test"].to_numpy()
    unseen = splits["unseen_mask"]
    probabilities = {}
    rows = []
    for name, model in models.items():
        p = attack_probability(model, splits["X_test"])
        probabilities[name] = p
        for label, mask in [("full_test", np.ones(len(y), dtype=bool)),
                            ("overlap_excluded_test", unseen)]:
            rows.append({"model": name, "partition": label, "policy": "default_0.5",
                         **binary_metrics(y[mask], p[mask])})
    p = probabilities[selected]
    for label, mask in [("full_test", np.ones(len(y), dtype=bool)),
                        ("overlap_excluded_test", unseen)]:
        rows.append({"model": selected, "partition": label, "policy": "validation_fpr_budget",
                     **binary_metrics(y[mask], p[mask], policy_threshold)})
    return pd.DataFrame(rows), probabilities


def breakdown(test, probability, threshold):
    temporary = pd.DataFrame({"attack_category": test.attack_cat.to_numpy(),
                              "label": test.label.to_numpy(),
                              "predicted_attack": (probability >= threshold).astype(int)})
    out = temporary.groupby(["attack_category", "label"], as_index=False).agg(
        rows=("predicted_attack", "size"), predicted_attacks=("predicted_attack", "sum"))
    out["alert_rate"] = out["predicted_attacks"] / out["rows"]
    return out.sort_values(["label", "rows"], ascending=[True, False])


def save_figure(fig, path):
    fig.savefig(path, dpi=145, bbox_inches="tight", facecolor="white")
    plt.close(fig)


def plot_results(validation, metrics, probabilities, splits, selected, threshold, output):
    output = Path(output)
    colors = {"Prior baseline": "#8792A2", "Decision tree": "#007D86",
              "Random forest": "#414C9E"}
    y = splits["y_test"].to_numpy()
    plt.rcParams.update({"font.size": 10, "axes.spines.top": False,
                         "axes.spines.right": False, "axes.titleweight": "bold"})
    # AP is the primary validation model-selection metric; test values are descriptive.
    fig, ax = plt.subplots(figsize=(8.0, 4.3))
    full = metrics.query("partition == 'full_test' and policy == 'default_0.5'")
    names = list(colors)
    x = np.arange(len(names))
    for offset, table, label, color in [(-0.17, validation, "Validation", "#69A9AA"),
                                        (0.17, full, "Official test", "#32466E")]:
        scores = [float(table.loc[table.model == n, "average_precision"].iloc[0]) for n in names]
        bars = ax.bar(x+offset, scores, width=0.31, label=label, color=color)
        ax.bar_label(bars, fmt="%.3f", padding=3, fontsize=9)
    ax.set(xticks=x, xticklabels=names, ylim=(0, 1.13), ylabel="Average precision",
           title="Model comparison: validation vs. held-out test")
    ax.legend(loc="upper center", bbox_to_anchor=(0.5,-0.14), ncol=2, frameon=False)
    ax.grid(axis="y", alpha=.2)
    save_figure(fig, output/"model_comparison.png")

    fig, ax = plt.subplots(figsize=(7.1, 4.6))
    for name, p in probabilities.items():
        precision, recall, _ = precision_recall_curve(y, p)
        ap = average_precision_score(y, p)
        ax.step(recall, precision, where="post", lw=1.8, color=colors[name], label=f"{name}: AP {ap:.3f}")
    ax.axhline(y.mean(), ls="--", color="#999999", lw=1, label="Attack prevalence")
    ax.set(xlim=(0,1), ylim=(0,1.02), xlabel="Attack recall", ylabel="Attack precision",
           title="Precision–recall on the official test set")
    ax.grid(alpha=.2); ax.legend(loc="lower left", frameon=False, fontsize=9)
    save_figure(fig, output/"precision_recall.png")

    fig, axes = plt.subplots(1, 2, figsize=(9.3, 4.3), constrained_layout=True)
    p = probabilities[selected]
    vmax = max(confusion_matrix(y, p>=0.5, labels=[0,1]).max(),
               confusion_matrix(y, p>=threshold, labels=[0,1]).max())
    for ax, t, title in zip(axes, [0.5, threshold], ["Default threshold", "Validation-selected threshold"]):
        cm = confusion_matrix(y, p>=t, labels=[0,1])
        disp = ConfusionMatrixDisplay(cm, display_labels=["Benign", "Attack"])
        disp.plot(ax=ax, cmap="Blues", colorbar=False, values_format=",d",
                  im_kw={"vmin":0,"vmax":vmax})
        ax.set_title(f"{title}\nThreshold {t:.3f}", fontsize=10)
    fig.suptitle(f"{selected} | Test confusion matrices", fontsize=13, weight="bold")
    save_figure(fig, output/"confusion_matrices.png")

    fig, ax = plt.subplots(figsize=(6.8, 4.6))
    ax.plot([0,1],[0,1],"--",color="#8B929B",label="Perfect calibration")
    for name,p in probabilities.items():
        if name=="Prior baseline":
            continue
        observed, predicted = calibration_curve(y,p,n_bins=10,strategy="quantile")
        ax.plot(predicted,observed,"o-",lw=1.5,color=colors[name],label=name)
    ax.set(xlim=(0,1),ylim=(0,1),xlabel="Mean predicted attack probability",
           ylabel="Observed attack frequency",title="Reliability diagram on held-out test")
    ax.grid(alpha=.2);ax.legend(frameon=False)
    save_figure(fig, output/"calibration.png")


# SECTION: SHAP explanations and consistency checks
def original_feature_names(transformed_names):
    """Map one-hot columns back to original feature names."""
    result = []
    for name in transformed_names:
        name = str(name)
        if name.startswith("num__"):
            result.append(name.removeprefix("num__"))
        elif name.startswith("cat__"):
            child = name.removeprefix("cat__")
            matches = [col for col in CAT if child.startswith(col + "_")]
            if len(matches) != 1:
                raise ValueError(f"Cannot map encoded feature {name}")
            result.append(matches[0])
        else:
            raise ValueError(f"Unknown transformed feature {name}")
    return result


def explain_model(model, selected, splits, output, threshold, sample_size=128):
    """Explain a fixed random sample plus one error (if available).

    Tree SHAP uses the tree-path-dependent reference distribution. Summing
    signed encoded contributions preserves local additivity when aggregating
    one-hot features. Explanations describe model behavior, not causality.
    """
    import shap
    output = Path(output)
    transformer = model.named_steps["preprocess"]
    classifier = model.named_steps["model"]
    X, y = splits["X_test"], splits["y_test"].to_numpy()
    rng = np.random.default_rng(SEED)
    random_indices = rng.choice(len(X), size=min(sample_size,len(X)), replace=False)
    probabilities = attack_probability(model, X)
    alerts = probabilities >= threshold
    errors = np.flatnonzero(alerts != y)
    example_idx = int(errors[0]) if len(errors) else int(random_indices[0])
    indices = np.concatenate([random_indices, [example_idx]])
    X_encoded = np.asarray(transformer.transform(X.iloc[indices]), dtype=np.float64)
    explainer = shap.TreeExplainer(classifier, feature_perturbation="tree_path_dependent")
    explanations = explainer(X_encoded, check_additivity=True)
    values, base_values = np.asarray(explanations.values), np.asarray(explanations.base_values)
    positive_class = int(np.flatnonzero(classifier.classes_ == 1)[0])
    if values.ndim != 3 or values.shape[-1] != len(classifier.classes_):
        raise RuntimeError(f"Unexpected SHAP shape: {values.shape}")
    v = values[:,:,positive_class]
    base = base_values[:,positive_class] if base_values.ndim == 2 else np.full(len(v),base_values[positive_class])
    reconstructed = base + v.sum(axis=1)
    max_error = float(np.max(np.abs(reconstructed - probabilities[indices])))
    if max_error > 1e-5:
        raise AssertionError(f"SHAP probability additivity failed ({max_error})")
    names = original_feature_names(transformer.get_feature_names_out())
    aggregated = np.column_stack([v[:,np.array(names)==col].sum(axis=1) for col in FEATURES])
    if not np.allclose(aggregated.sum(axis=1),v.sum(axis=1),atol=1e-10):
        raise AssertionError("Feature aggregation changed total SHAP contribution.")
    importance = pd.DataFrame({
        "feature":FEATURES,
        "mean_abs_grouped_shap":np.abs(aggregated[:-1,:]).mean(axis=0),
    }).sort_values("mean_abs_grouped_shap",ascending=False)
    importance.to_csv(output/"shap_importance.csv",index=False)
    top = importance.head(12).iloc[::-1]
    fig,ax = plt.subplots(figsize=(8,5.2))
    ax.barh(top.feature,top.mean_abs_grouped_shap,color="#007D86")
    ax.set(xlabel="Mean |grouped SHAP contribution| (attack probability)",
           title=f"{selected} | Global explanation ({len(random_indices)} test records)")
    ax.grid(axis="x",alpha=.2)
    save_figure(fig,output/"shap_global.png")

    local = pd.DataFrame({"feature":FEATURES,"shap_contribution":aggregated[-1,:],
                          "observed_value":[str(X.iloc[example_idx][c]) for c in FEATURES]})
    local["abs_contribution"] = local.shap_contribution.abs()
    local = local.sort_values("abs_contribution",ascending=False)
    local.to_csv(output/"shap_local.csv",index=False)
    top_local=local.head(10).iloc[::-1]
    actual, predicted = int(y[example_idx]), int(alerts[example_idx])
    example_type = ("false positive" if actual==0 and predicted==1 else
                    "false negative" if actual==1 and predicted==0 else "correct prediction")
    fig,ax=plt.subplots(figsize=(8,5))
    ax.barh(top_local.feature,top_local.shap_contribution,
            color=np.where(top_local.shap_contribution>=0,"#C45D33","#3467A7"))
    ax.axvline(0,color="#777777",lw=1)
    ax.set(xlabel="Contribution to predicted attack probability",
           title=f"Local explanation | {example_type.capitalize()}\n"
                 f"Base {base[-1]:.3f} + all contributions = {probabilities[example_idx]:.3f}")
    ax.grid(axis="x",alpha=.2)
    save_figure(fig,output/"shap_local.png")
    return {
        "shap_version":shap.__version__, "global_sample_rows":len(random_indices),
        "max_probability_additivity_error":max_error,
        "local_test_row_index":example_idx,"local_actual_label":actual,
        "local_predicted_label":predicted,"local_example_type":example_type,
        "local_attack_probability":float(probabilities[example_idx]),
        "local_base_probability":float(base[-1]),
        "local_sum_contributions":float(aggregated[-1].sum()),
        "top_features":importance.head(5).feature.tolist(),
    }


# SECTION: Persist outputs and run the complete experiment
def save_json(path, obj):
    Path(path).write_text(json.dumps(obj,indent=2,allow_nan=False)+"\n",encoding="utf-8")


def run_experiment(data_dir="data/raw", output="results", n_jobs=4):
    output = Path(output); output.mkdir(parents=True,exist_ok=True)
    train,test=load_data(data_dir)
    dataset=describe_dataset(train,test)
    dataset.to_csv(output/"dataset_summary.csv",index=False)
    print(dataset.to_string(index=False),flush=True)
    splits=prepare_splits(train,test)
    save_json(output/"split_summary.json",splits["split_summary"])
    models,validation,selected,threshold,val_policy=train_and_select(splits,n_jobs=n_jobs)
    validation.to_csv(output/"validation_metrics.csv",index=False)
    save_json(output/"selection.json",{"selected_model":selected,
                "criterion":"highest validation average precision among learned models",
                "fpr_budget":FPR_BUDGET,"threshold":threshold,
                "validation_policy_metrics":val_policy})
    # This is the first evaluation of the frozen models on the official test labels.
    metrics,probabilities=evaluate_test(models,splits,selected,threshold)
    metrics.to_csv(output/"test_metrics.csv",index=False)
    breakdown(test,probabilities[selected],threshold).to_csv(output/"test_category_breakdown.csv",index=False)
    plot_results(validation,metrics,probabilities,splits,selected,threshold,output)
    explanation=explain_model(models[selected],selected,splits,output,threshold)
    save_json(output/"explanation.json",explanation)
    save_json(output/"run_metadata.json",{
        "seed":SEED,"python":platform.python_version(),"numpy":np.__version__,
        "pandas":pd.__version__,"scikit_learn":sklearn.__version__,
        "shap":explanation["shap_version"],
        "source":"UNSW-NB15 benchmark (pinned mirror; no raw records redistributed)",
        "files":FILES,
        "feature_count":len(FEATURES),
        "excluded_columns":META,
    })
    print("\nSelected:",selected,"Validation threshold:",threshold,flush=True)
    print(metrics[["model","partition","policy","accuracy","recall","precision","f1",
                   "false_positive_rate","average_precision"]].to_string(index=False),flush=True)
    return {"dataset":dataset,"splits":splits,"models":models,"validation":validation,
            "selected":selected,"threshold":threshold,"metrics":metrics,"explanation":explanation}
