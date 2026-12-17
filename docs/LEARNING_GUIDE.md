# Learn the project before discussing it

This is an AI-assisted research prototype. Read the notebook, rerun it,
and understand the following concepts before describing the project as
your own independent technical achievement.

## The core idea

A network-flow record represents a communication between hosts with
attributes such as its duration, packet counts, byte counts and protocol.
The model receives 42 observed features and predicts whether the record
is benign (0) or an attack (1). The dataset labels are supplied by its
creators. This is supervised binary classification, not unsupervised
anomaly detection or live attack prevention.

## Five essentials

1. **Features vs. target.** Features are what the classifier sees. The
   target is what it learns to predict. Row ID and attack category are
   excluded, because they could leak artificial ordering or ground truth.
2. **Train, validation, test.** Use the fitting records for learning,
   validation records for model selection and the alert threshold, and the
   official test records only for final evaluation. Identical-feature
   records stay together when splitting training and validation.
3. **Decision tree vs. random forest.** A tree learns a sequence of
   feature-based rules. A forest combines the predicted class probabilities
   of many trees. The aggregation can generalize better but makes a single
   decision harder to inspect.
4. **Classification metrics.** Attack recall = TP/(TP+FN), precision =
   TP/(TP+FP), false-positive rate = FP/(FP+TN), and F1 is the harmonic
   mean of precision and recall. Average precision summarizes the
   precision-recall curve across thresholds. Accuracy alone is inadequate
   for imbalanced data. Brier score measures mean squared probability
   error (lower is better).
5. **SHAP.** Tree SHAP attributes model predictions to input features.
   For an attack probability, the reference probability plus the signed
   contributions should recover the prediction. SHAP explanations are
   about the fitted model; they do not prove that a feature causes attacks.

## Questions to answer after you rerun the notebook

- How many examples are in the training and test partitions?
- Why are `id` and `attack_cat` excluded?
- Why group repeated flows in the internal validation split?
- In the test confusion matrix, which cells represent missed attacks and
  unnecessary alarms?
- Why was the alert threshold chosen using validation only?
- Does the validation false-positive budget still hold on the test set?
- Why does performance change when overlapping records are excluded?
- Which model was selected, and why?
- What is the base probability in the SHAP local explanation? Which
  features move the predicted probability toward or away from an alert?
- What would have to change to evaluate the model on current, independent
  network traffic?

## Next steps you can do yourself

Change the threshold policy's validation FPR budget, predict how recall
and false alarms will change, and rerun. Try a depth-limited logistic
baseline or compare different minimum leaf sizes using validation only.
Keep a journal of your hypotheses and measured outcomes. Avoid repeatedly
optimizing to the official test set; acquire a separate benchmark for new
experiments. No live traffic, active probing or attack execution is required.
