"""Generate the standalone Colab notebook from the canonical project source."""
import re
from pathlib import Path
import nbformat as nbf

ROOT=Path(__file__).resolve().parent
source=(ROOT/"src/ids.py").read_text()
sections={}
parts=re.split(r"^# SECTION: (.+)\n",source,flags=re.M)
for i in range(1,len(parts),2):
    sections[parts[i]]=parts[i+1].strip()
cells=[]
md=lambda text: cells.append(nbf.v4.new_markdown_cell(text.strip()))
code=lambda text: cells.append(nbf.v4.new_code_cell(text.strip()))

md("""
# Explainable machine learning for network intrusion detection

**Portfolio research prototype · UNSW-NB15**

**Research question:** Can a binary network-intrusion classifier rank malicious
traffic effectively, reduce false alarms through a validation-selected
threshold, and explain individual predictions? Does an alert threshold that
meets a false-alarm budget on validation data still meet it on the official test
partition?

This is an AI-assisted, defensive learning project. It processes pre-labeled
benchmark data offline, not live network traffic. Results should not be treated
as production security guarantees.

## Quick start

Open this notebook in Google Colab (CPU runtime is enough), then select
**Runtime → Run all**. The cells download about 46 MB of data from a
commit-pinned public mirror, verify SHA-256, train three fixed models, evaluate
the supplied test split, and produce explanations and figures. No account
credentials are needed. Local reproducibility instructions and exact
dependency versions are in the repository README. If Colab reports dependency
conflicts, install the listed requirements in a fresh runtime and restart
before re-running. Results are written to `results/`.
""")
code("""
# Install SHAP only if needed; the other libraries are normally preinstalled in Colab.
import sys
import subprocess
import importlib.util
if importlib.util.find_spec("shap") is None:
    subprocess.check_call([sys.executable, "-m", "pip", "install", "shap==0.50.0"])
""")
md("""
## 1. Setup and dataset provenance

UNSW Canberra generated this labeled traffic benchmark in a controlled cyber
range. It has two supplied partitions: 175,341 training records and 82,332
test records. The historical, partly synthetic setting limits generalization.

- Primary dataset: https://research.unsw.edu.au/projects/unsw-nb15-dataset
- Moustafa & Slay (2015), MilCIS: https://doi.org/10.1109/MilCIS.2015.7348942
- Moustafa & Slay (2016), ISJ: https://doi.org/10.1080/19393555.2015.1125974

The code downloads the fixed mirror copies, not an official UNSW-hosted
distribution. See the repository's `docs/DATASET.md` for provenance, license
conditions, additional author references and limitations.
""")
code(sections["Imports and reproducibility"])
md("""
### Load and check data

The model sees only 42 flow-derived features. Ground-truth `attack_cat`,
`label` and the sequential row ID are excluded from inputs. The attack category
is retained only for error analysis after evaluation.
""")
code(sections["Dataset access and validation"])
code("""
from IPython.display import display, Image
DATA_DIR, OUTPUT = Path("data/raw"), Path("results")
OUTPUT.mkdir(parents=True, exist_ok=True)
train, test = load_data(DATA_DIR)
dataset = describe_dataset(train, test)
dataset.to_csv(OUTPUT/"dataset_summary.csv", index=False)
display(dataset)
display(train[FEATURES + ["label"]].head())
""")
md("""
## 2. Leakage-aware split and preprocessing

The official training partition is split with a fixed stratified group
procedure. Groups correspond to identical feature fingerprints; no such group
can occur in both fitting and validation sets. As a separate diagnostic,
we also report test performance after excluding records whose complete
feature vectors occur anywhere in the supplied training partition.

Numeric missing values are imputed using fit-set medians; categories use
fit-set imputation and one-hot encoding with unknown categories ignored.
Preprocessing is fitted inside each model pipeline. No scaling is required
for the chosen tree-based models.
""")
code(sections["Leakage-aware validation and model definitions"])
code("""
splits = prepare_splits(train, test)
print(json.dumps(splits["split_summary"], indent=2))
""")
md("""
## 3. Model fitting, validation and threshold selection

**Baseline:** predicts the observed training class prior for every record.
**Decision tree:** learns a bounded tree of rules.
**Random forest:** averages 100 bounded trees.

Average precision (AP) is used to choose between the learned models on
validation data. For the selected model, choose the validation threshold
that maximizes recall under a 5% false-positive-rate (FPR) budget. The
official test labels have not been used for choosing models or thresholds.

FPR = FP/(FP+TN), recall = TP/(TP+FN), precision = TP/(TP+FP).
""")
code(sections["Metrics and a validation-only alert policy"])
code("""
models, validation, selected, threshold, val_policy = train_and_select(splits)
validation.to_csv(OUTPUT/"validation_metrics.csv", index=False)
display(validation[["model","accuracy","recall","precision","f1","false_positive_rate",
                    "average_precision","roc_auc","brier_score"]].round(4))
print("Selected model:", selected)
print("Validation-selected threshold:", round(threshold, 6))
display(pd.DataFrame([val_policy]).round(4))
""")
md("""
## 4. Frozen-model test evaluation

Evaluate each model at its default threshold and the selected model at
the validation-derived threshold on the supplied test partition. The
overlap-excluded test subset is a sensitivity analysis, not an independent
new dataset; test rows can still share capture-session context.
""")
code(sections["Final benchmark evaluation and figures"])
code("""
metrics, probabilities = evaluate_test(models, splits, selected, threshold)
metrics.to_csv(OUTPUT/"test_metrics.csv", index=False)
display(metrics[["model","partition","policy","rows","accuracy","precision",
                 "recall","f1","false_positive_rate","average_precision"]].round(4))
plot_results(validation, metrics, probabilities, splits, selected, threshold, OUTPUT)
category_table = breakdown(test, probabilities[selected], threshold)
category_table.to_csv(OUTPUT/"test_category_breakdown.csv", index=False)
display(category_table.round(4))
for filename in ["model_comparison.png","precision_recall.png",
                 "confusion_matrices.png","calibration.png"]:
    display(Image(filename=str(OUTPUT/filename)))
""")
md("""
### Interpret the results

The selected threshold was constrained only on validation. A higher test FPR
than the target is evidence of a changed error profile between the partitions,
not a violation of the selection algorithm. Never present a validation-only
false alarm target as a deployment guarantee. The baseline and the overlap
analysis help put the learned models' scores in context.

The reliability diagram compares predicted probabilities to observed
attack frequencies. Brier score is the mean squared probability error.
A classifier can rank traffic well even if its probabilities are poorly
calibrated.
""")
md("""
## 5. Explainability: Tree SHAP

Tree SHAP assigns a signed contribution to each encoded feature in the
selected model. We aggregate one-hot contributions back to the original
feature, preserving additivity, and summarize 128 reproducibly sampled test
records. For one actual classification error, the base attack probability
plus all signed contributions must reconstruct the prediction. The code
asserts this numerically.

The local plot shows only the ten largest contributions; the full
contribution ledger is saved to a CSV. Attribution is not causation, and
does not demonstrate adversarial robustness.

SHAP reference: Lundberg & Lee (2017), https://arxiv.org/abs/1705.07874
""")
code(sections["SHAP explanations and consistency checks"])
code("""
explanation = explain_model(models[selected], selected, splits, OUTPUT, threshold)
print(json.dumps(explanation, indent=2))
display(Image(filename=str(OUTPUT/"shap_global.png")))
display(Image(filename=str(OUTPUT/"shap_local.png")))
display(pd.read_csv(OUTPUT/"shap_local.csv").head(10))
""")
md("""
## 6. Save audit artifacts

The tables, charts, split counts, validation threshold, SHAP check, dataset
fingerprints, and package versions are saved for reproducibility.
""")
code(sections["Persist outputs and run the complete experiment"].split("\ndef run_experiment(")[0].strip())
code("""
save_json(OUTPUT/"split_summary.json", splits["split_summary"])
save_json(OUTPUT/"selection.json", {
    "selected_model": selected,
    "criterion": "highest validation average precision among learned models",
    "fpr_budget": FPR_BUDGET, "threshold": threshold,
    "validation_policy_metrics": val_policy,
})
save_json(OUTPUT/"explanation.json", explanation)
save_json(OUTPUT/"run_metadata.json", {
    "seed": SEED, "python": platform.python_version(), "numpy": np.__version__,
    "pandas": pd.__version__, "scikit_learn": sklearn.__version__,
    "shap": explanation["shap_version"],
    "source": "UNSW-NB15 benchmark (pinned mirror; no raw records redistributed)",
    "files": FILES, "feature_count": len(FEATURES), "excluded_columns": META,
})
print("Saved", len(list(OUTPUT.iterdir())), "audit artifacts to", OUTPUT.resolve())
""")
md("""
## 7. Scope and next steps

- This is an undergraduate-level, AI-assisted research prototype, not a
  deployed intrusion detection system.
- The historic, partly simulated benchmark, high attack prevalence, repeated
  records and lack of independent modern traffic limit generalization.
- Exact-feature grouping and overlap filtering do not replace temporal or
  capture-session validation.
- The 5% FPR constraint does not promise 5% on test or production traffic;
  probabilities are not explicitly recalibrated.
- SHAP explains the fitted model using its internal path-dependent reference
  distribution, not the true causal security mechanism. Only a sample is
  summarized globally.
- Future work should use a fresh, capture-aware, time-aware benchmark;
  validate costs and calibration with an operationally representative class
  prior; and examine whether explanations are stable.
""")
nb=nbf.v4.new_notebook(cells=cells,metadata={
 "kernelspec":{"display_name":"Python 3","language":"python","name":"python3"},
 "language_info":{"name":"python","version":"3.12","file_extension":".py","mimetype":"text/x-python"},
})
nbf.validate(nb)
nbf.write(nb,ROOT/"notebooks/Network_Intrusion_Detection.ipynb")
