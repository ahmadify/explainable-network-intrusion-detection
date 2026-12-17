# Dataset provenance: UNSW-NB15

UNSW Canberra's Cyber Range Lab generated labeled network-flow records
using a mixture of normal behavior and simulated attacks. The two benchmark
CSV partitions are specified by the dataset authors: **175,341** training
records and **82,332** test records. There are 42 model features, a row ID,
an attack category and a binary label in these files. The target is
`label` (0 benign, 1 attack); the attack category is used only for the
post-evaluation breakdown, never as an input.

Primary source: https://research.unsw.edu.au/projects/unsw-nb15-dataset

The primary page grants free academic research use and specifies citation
requirements; commercial use requires the authors' agreement. No raw data,
model weights, packet captures or real network credentials are distributed
in this repository. The code downloads the two labeled CSVs from a public
mirror pinned to a commit and verifies SHA-256 before parsing them. The
mirror is not an official UNSW distribution channel; row counts, columns,
labels and SHA-256 are checked for reproducibility, not independently
authenticated against an official checksum. For official data and terms,
consult the primary source.

Mirror: https://github.com/Sambhram-Gaonkar/IDNResearch/tree/d9901df38911adfe4904ae7d6e4ab7c4dd0bf74f/data

| File | Record count | SHA-256 |
|---|---:|---|
| UNSW_NB15_training-set.csv | 175341 | `0ebd9eb06d53ae223fbe7948737985e851e00e9c20140508d653de4b1655fdd6` |
| UNSW_NB15_testing-set.csv | 82332 | `7ec02e7e44d72bd265716b33fda0c7f2188b658e3a4ae1aa2c4b306134cd818c` |

## References

- Moustafa, N. & Slay, J. (2015). *UNSW-NB15: a comprehensive data set for network intrusion detection systems (UNSW-NB15 network data set).* Military Communications and Information Systems Conference (MilCIS), IEEE. https://doi.org/10.1109/MilCIS.2015.7348942
- Moustafa, N. & Slay, J. (2016). *The evaluation of Network Anomaly Detection Systems: Statistical analysis of the UNSW-NB15 dataset and the comparison with the KDD99 dataset.* Information Security Journal: A Global Perspective. https://doi.org/10.1080/19393555.2015.1125974
- Moustafa, N. (2017). *Designing an online and reliable statistical anomaly detection framework for dealing with large high-speed network traffic.* PhD thesis, UNSW Canberra.
- See the additional publications and citation instructions listed at the [official dataset page](https://research.unsw.edu.au/projects/unsw-nb15-dataset), including *A New Threat Intelligence Scheme for Safeguarding Industry 4.0 Systems*; *Anomaly Detection System Using Beta Mixture Models and Outlier Detection*; *Flow Aggregator Module for Analysing Network Traffic*; and *A Network Forensic Scheme Using Correntropy-Variation for Attack Detection*.

SHAP reference: Lundberg, S.M. & Lee, S.-I. (2017). *A Unified Approach to Interpreting Model Predictions.* Advances in Neural Information Processing Systems 30. https://arxiv.org/abs/1705.07874

## What this dataset does not prove

This is historical lab-generated data rather than a contemporary production
deployment. Repeated flow records are common; the benchmark classes are
not necessarily representative of real operational prevalence. The study
reports an overlap-excluded test subset in addition to the standard
benchmark, but identical-feature filtering does not remove every possible
form of dependence (e.g. same campaigns or capture sessions). No timestamps
or grouping IDs suitable for temporal validation are provided in these
CSV files. Findings do not establish generalization to modern networks.
