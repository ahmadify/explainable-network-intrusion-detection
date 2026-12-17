# Verification record

The final artifact was tested in Python 3.12.16 with the recorded package
versions in `results/run_metadata.json` and `requirements.txt`.

- Both CSV inputs were downloaded and their SHA-256 checksums verified;
  schema, binary labels, label/category consistency and row counts checked.
- All 10 unit tests passed with `python -m unittest discover -s tests -v`.
- The complete command-line experiment ran twice to completion. All final
  result files are from a real run; neither the data nor metrics were invented.
- All 14 notebook code cells ran sequentially in a local IPython process with
  captured actual text/table/image outputs. Notebook format was validated,
  and all result CSVs agreed with the command-line run within floating-point
  tolerance.
- The standard notebook-kernel runner could not start its kernel due to the
  execution host's socket restrictions. The local IPython cell execution
  was used as the fallback. Google Colab itself was not separately run.
- The two models were compared on validation, and the selected alert
  threshold was derived only from validation. The feature grouping assertion
  and Tree SHAP additivity assertion passed in both execution paths.
- All six figures were decoded and visually inspected. No raw benchmark
  files are part of the published repository.

Reproduction in a different environment may produce small floating-point or
version-related differences. The notebook and CLI report the actual package
versions and data fingerprints used in their runs.
