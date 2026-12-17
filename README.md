# Explainable Network Intrusion Detection

A reproducible undergraduate research prototype exploring **trustworthy machine
learning for defensive network security** on the UNSW-NB15 benchmark.

[Open the notebook in Google Colab](https://colab.research.google.com/github/ahmadify/explainable-network-intrusion-detection/blob/main/notebooks/Network_Intrusion_Detection.ipynb) ·
[Research results](docs/RESULTS.md) · [Dataset provenance](docs/DATASET.md) ·
[Learning guide](docs/LEARNING_GUIDE.md) · [Verification record](docs/VALIDATION.md)

## Research question

Can a flow-based intrusion detector maintain a useful balance between detecting
attacks and avoiding unnecessary alerts, and can its predictions be explained?
In particular, does a threshold selected to satisfy a validation false-alarm
budget transfer to the official held-out partition?

This question matters because a high classification score is not sufficient
evidence that a security system is reliable. False positives burden analysts;
false negatives miss malicious traffic.

## Method

- **Dataset:** UNSW-NB15 benchmark, 175,341 official training records and 82,332
  official test records; binary target (benign / attack), 42 input features.
  The CSV copies are commit-pinned and SHA-256 checked on download.
- **Leakage controls:** remove ID and ground-truth attack category; learn
  preprocessing using fit records only; group identical feature fingerprints
  when splitting the official training partition into fit and validation data.
  Report a separate test sensitivity analysis after excluding exact feature
  vectors present anywhere in official training data.
- **Models:** prior-probability baseline, bounded decision tree, and 100-tree
  random forest. Choose between learned models by **validation average
  precision**. No tuning on official test labels.
- **Alert policy:** maximize recall on validation subject to a 5% FPR constraint,
  then freeze the threshold and evaluate on test.
- **Explainability:** Tree SHAP global and local attributions, grouped back to
  the original feature names, with numerical additivity verification.

## Results

The following values were measured by running the code on the pinned data.
The random forest was selected on validation AP (0.9962; decision tree
0.9935). Its test ranking AP was 0.9865.

**Official test partition, 82,332 records**

| Model / policy | Accuracy | Precision | Recall | F1 | False-positive rate | AP |
|---|---:|---:|---:|---:|---:|---:|
| Prior baseline (0.5) | 55.06% | 55.06% | 100.00% | 0.7102 | 100.00% | 0.5506 |
| Decision tree (0.5) | 85.30% | 79.84% | 98.06% | 0.8802 | 30.33% | 0.9564 |
| Random forest (0.5) | 84.90% | 78.79% | 99.31% | 0.8786 | 32.76% | 0.9865 |
| **Random forest (validation-selected 0.679845)** | **90.79%** | **88.47%** | **95.76%** | **0.9197** | **15.28%** | **0.9865** |

*AP is threshold-independent. The selected operating threshold was obtained
from validation, not by maximizing test accuracy or F1.*

![Test confusion matrices](results/confusion_matrices.png)

### A reliability finding, not a deployment claim

The frozen threshold reduced unnecessary alerts from 12,120 to 5,655 on the
official test partition, at the cost of increasing missed attacks from 315 to
1,924. However, the **5.00% validation FPR became 15.28% on test**.
The error profile changed between the partitions; the benchmark does not
establish which source of shift caused this, or how the model would perform
on real modern networks.

8,541 test records shared exact feature fingerprints with official training
records. On the remaining 73,791 records the selected policy had AP 0.9823,
F1 0.9103, recall 95.01%, and FPR 14.79%. The sensitivity analysis reduces one
source of duplication bias but is not a fresh independent test dataset.

![Precision recall curves](results/precision_recall.png)

### Model explanations

The global Tree SHAP summary is based on 128 uniformly sampled test records;
the strongest grouped features in this sample are `sttl`, `ct_state_ttl`,
`dttl`, `state` and `swin`. They describe what this model used, not causal
proof of an intrusion.

![Global SHAP values](results/shap_global.png)

The local example is a false alarm for a labeled benign record. The model's
reference attack probability (0.6806) plus all contributions (+0.2005)
recovers the estimated probability (0.8811). The maximum probability
reconstruction error across the explained records was below 1.5e-15.

![Local SHAP values](results/shap_local.png)

## Run it

### Option 1 — Google Colab

Open the [standalone notebook](https://colab.research.google.com/github/ahmadify/explainable-network-intrusion-detection/blob/main/notebooks/Network_Intrusion_Detection.ipynb).
Select **Runtime → Run all**. CPU is sufficient; data download is approximately
46 MB. The notebook does not need the rest of the repository to execute.
Internet access is required on first run. Runtime and dependencies may differ
from the recorded local Python 3.12 environment. The notebook is provided with
executed outputs from the verified local run.

### Option 2 — locally

Use Python 3.12 and a fresh environment:

```bash
git clone https://github.com/ahmadify/explainable-network-intrusion-detection.git
cd explainable-network-intrusion-detection
python -m venv .venv
# Windows CMD:
.venv\Scripts\activate.bat
# Linux / macOS (instead):
# source .venv/bin/activate
python -m pip install -r requirements.txt
python run_experiment.py
python -m unittest discover -s tests -v
```

The run downloads the files under `data/raw/` and generates CSVs, figures and
JSON audit metadata under `results/`. Ten unit tests check schema validation,
target exclusion, preprocessing behavior, grouping, metric calculations and
threshold selection. The full CLI run also verifies dataset integrity and
SHAP additivity. For notebook tooling, install `requirements-notebook.txt`.

## Repository structure

```
notebooks/Network_Intrusion_Detection.ipynb   Standalone analysis and outputs
src/ids.py                                  Core experimental pipeline
run_experiment.py                           Command-line experiment
tests/test_ids.py                           Automated unit tests
results/                                    Verified benchmark outputs
docs/DATASET.md                             Data origin, citations and caveats
docs/RESULTS.md                             Analysis and limitations
docs/LEARNING_GUIDE.md                      Concepts and interview review
tools_build_notebook.py                     Rebuild notebook from core source
```

## Limitations and responsible use

The data are historical, partly simulated, and not representative of a
current production network or attack prevalence. The split is not guaranteed
to be capture-session independent or time ordered. Exact-vector grouping
does not eliminate all dependence. The models are offline binary
classifiers, not a real-time IDS, traffic scanner, or attack-prevention
system. Probabilities have not been separately calibrated. SHAP estimates
feature contributions for a particular model and sample and does not prove
causality, security, fairness, or adversarial robustness. The 5% validation
FPR is an experimental constraint, not a safety guarantee.

Future work: independent modern datasets with capture/time separation,
probability calibration and an operationally informed threshold, stability
of explanations, and reproducible larger-scale evaluation.

**Data credit and use:** UNSW Canberra, Nour Moustafa and Jill Slay.
See [dataset source](https://research.unsw.edu.au/projects/unsw-nb15-dataset) and
[references](docs/DATASET.md). Raw datasets are not redistributed here.

**Development transparency:** This portfolio prototype was created with
substantial AI coding and documentation assistance as an undergraduate
learning exercise. Metrics are actual executed benchmark results; the
project is intended for review, replication and study, not as a claim of
independent mastery or novel peer-reviewed research.
