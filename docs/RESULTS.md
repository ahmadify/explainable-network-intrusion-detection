# Experimental findings

## Design and data integrity

This study asks whether model ranking quality and a validation-constrained
alert threshold transfer to the official UNSW-NB15 test partition, and what
model attributions reveal about a false alarm.

The pinned CSVs passed SHA-256 checks and strict schema checks. The sample
sizes are 175,341 train (119,341 attack, 56,000 benign) and 82,332 test
(45,332 attack, 37,000 benign). The training-side split contained 140,274 fit
records and 35,067 validation records. Feature fingerprints did not overlap
between fit and validation. There were no missing feature values in the
provided copies. The attack class prevalence falls from approximately 68.06%
on training to 55.06% on test, which is one observable partition difference.

## Model selection and threshold policy

Random forest achieved validation AP 0.996223, versus 0.993508 for the
decision tree and 0.680611 for the constant-prior baseline. The selected
forest uses 100 trees, depth at most 15 and a minimum of 5 records per leaf.
All model configurations were fixed before test scoring. The model was not
refitted on validation records after selection, preserving the same fitted
probability estimates used to choose the threshold.

Threshold 0.6798447239788892 maximized attack recall under the validation
FPR budget of 0.05. It attained validation recall 94.31%, precision 97.57%,
F1 0.9591, and FPR 5.00%. The validation threshold was applied unchanged to
the official test.

## Official test performance

| Random forest operating policy | TP | FP | TN | FN | Recall | FPR |
|---|---:|---:|---:|---:|---:|---:|
| Default 0.5 | 45,017 | 12,120 | 24,880 | 315 | 99.31% | 32.76% |
| Validation-derived threshold | 43,408 | 5,655 | 31,345 | 1,924 | 95.76% | 15.28% |

Raising the threshold removed 6,465 false alarms and introduced 1,609
additional missed attacks relative to the default threshold. The higher
threshold improves test F1 to 0.9197, but the validation FPR target does not
transfer. No retrospective test-based threshold selection is performed.
The official test AP is 0.9865; test Brier score is 0.08586, compared with
0.03422 on validation. The latter comparison reflects different data
distributions and class prevalence, not just calibration in isolation.

### Duplicate and category sensitivity

Official training contains 74,301 repeated feature rows beyond the first
occurrence; the official test contains 28,386. 8,541 test rows have
fingerprints matching official training feature vectors; 73,791 do not.
On the latter subset, the selected policy yields 90.29% accuracy,
95.01% recall, 87.37% precision, F1 0.9103, FPR 14.79%, and AP 0.9823.

The category breakdown is descriptive only. For example, the selected policy
detects 4,330 of 6,062 labeled Fuzzers records (71.43%), substantially below
overall attack recall; the smallest attack categories have few examples.
This analysis must not be used to advertise uniform detection across attack
types. The breakdown includes benign traffic, whose alert rate is the FPR.
See `results/test_category_breakdown.csv`.

## Explanation and audit

The five highest mean absolute grouped SHAP contributions in the 128-record
test sample are sttl, ct_state_ttl, dttl, state and swin. The global result
can vary with the sample and model. The local example is a test false
positive with observed benign label and probability 0.881142; the tree
reference probability is 0.680599 and summed grouped contributions are
+0.200543. The verified maximum additivity error was 1.4433e-15. The feature
importance and local contribution CSVs retain full numerical detail; the
figures show only the leading features for readability. Explanations are
model-specific associations, not evidence of causal attack mechanisms.

## Reproducibility and remaining limits

- Input checksums, version metadata, fixed random seed, model-selection
  record, validation and test tables, threshold, and explanation checks are
  saved in the results directory.
- Ten automated unit tests passed; the complete command-line experiment
  completed successfully.
- This one benchmark, historical controlled traffic, highly artificial attack
  prevalence and repeated traffic do not establish production reliability.
  Fingerprints are a practical duplicate diagnostic, not capture-aware
  separation. The test was evaluated once with fixed model and threshold
  choices. Future work requires independent capture/time-split benchmarks,
  probability calibration, realistic alert cost analysis, and explanation
  stability tests.
