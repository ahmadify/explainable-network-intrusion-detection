import unittest
import numpy as np
import pandas as pd

from src.ids import (
    CAT, FEATURES, META, NUM, binary_metrics, feature_frame, hashes,
    original_feature_names, preprocessor, select_threshold, validate_frame,
)


def tiny_frame(n=6):
    df = pd.DataFrame({c: np.arange(n, dtype=float) for c in NUM})
    for c in CAT:
        df[c] = ["a", "b"] * (n // 2)
    df["id"] = np.arange(n)
    df["label"] = [0, 1] * (n // 2)
    df["attack_cat"] = ["Normal", "Generic"] * (n // 2)
    return df


class DatasetTests(unittest.TestCase):
    def test_schema_and_target_exclusion(self):
        data = validate_frame(tiny_frame())
        X = feature_frame(data)
        self.assertEqual(list(X.columns), FEATURES)
        self.assertEqual(len(FEATURES), 42)
        self.assertTrue(set(META).isdisjoint(X.columns))

    def test_inconsistent_label_rejected(self):
        data = tiny_frame()
        data.loc[0, "attack_cat"] = "Generic"
        with self.assertRaisesRegex(ValueError, "disagree"):
            validate_frame(data)

    def test_extra_column_rejected(self):
        data = tiny_frame()
        data["leakage"] = data["label"]
        with self.assertRaisesRegex(ValueError, "schema"):
            validate_frame(data)

    def test_missing_label_rejected(self):
        data = tiny_frame()
        data.loc[0, "label"] = np.nan
        with self.assertRaises(ValueError):
            validate_frame(data)

    def test_hash_ignores_metadata_and_index(self):
        data = tiny_frame()
        first = hashes(feature_frame(data.iloc[[0]]))
        clone = data.iloc[[0]].copy()
        clone.index = [99]
        clone["id"] = 999
        self.assertEqual(first[0], hashes(feature_frame(clone))[0])

    def test_unknown_category_and_missing_numeric(self):
        X = feature_frame(tiny_frame())
        processor = preprocessor().fit(X)
        future = X.iloc[:1].copy()
        future.loc[:, "proto"] = "new_protocol"
        future.loc[:, "dur"] = np.nan
        transformed = processor.transform(future)
        self.assertTrue(np.isfinite(transformed).all())
        self.assertEqual(transformed.shape[1], len(processor.get_feature_names_out()))


class MetricTests(unittest.TestCase):
    def test_confusion_matrix_and_rates(self):
        m = binary_metrics([0,0,0,1,1,1],[.1,.9,.2,.6,.8,.1])
        self.assertEqual((m["tn"],m["fp"],m["fn"],m["tp"]),(2,1,1,2))
        self.assertAlmostEqual(m["false_positive_rate"],1/3)
        self.assertAlmostEqual(m["recall"],2/3)
        self.assertAlmostEqual(m["precision"],2/3)
        self.assertAlmostEqual(m["f1"],2/3)

    def test_threshold_obeys_budget(self):
        y = [0,0,0,0,1,1,1,1]
        p = [.01,.2,.3,.4,.2,.5,.6,.7]
        t = select_threshold(y,p,budget=0)
        m = binary_metrics(y,p,t)
        self.assertEqual(m["false_positive_rate"],0)
        self.assertAlmostEqual(m["recall"],.75)

    def test_no_alert_policy_serializable(self):
        y = [0,0,1,1]
        p = [1.,1.,.8,.7]
        t = select_threshold(y,p,budget=0)
        self.assertTrue(np.isfinite(t))
        self.assertGreater(t,1.0)
        self.assertEqual(binary_metrics(y,p,t)["tp"],0)

    def test_feature_group_mapping(self):
        self.assertEqual(original_feature_names(["num__dur","cat__proto_tcp",
            "cat__service_ftp_data","cat__state_FIN"]), ["dur","proto","service","state"])


if __name__ == "__main__":
    unittest.main()
