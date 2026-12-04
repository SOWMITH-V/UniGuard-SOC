
import unittest

import numpy as np

from machine_learning.feature_extractor import FEATURE_COLUMNS
from machine_learning.preprocessing import TrafficPreprocessor


class TestTrafficPreprocessor(unittest.TestCase):

    def setUp(self):
        self.training_data = [
            {
                column: 1.0
                for column in FEATURE_COLUMNS
            }
            for _ in range(4)
        ]

        for index, row in enumerate(self.training_data):
            row["ip_version"] = 4 if index < 2 else 6
            row["protocol"] = 6 if index % 2 == 0 else 17
            row["packet_count"] = index + 1
            row["total_bytes"] = (index + 1) * 100
            row["duration"] = float(index + 1)

        self.preprocessor = TrafficPreprocessor()

    def test_fit_transform(self):
        result = self.preprocessor.fit_transform(
            self.training_data
        )

        self.assertEqual(result.shape[0], 4)
        self.assertGreater(result.shape[1], 0)
        self.assertTrue(np.isfinite(result).all())

    def test_transform_after_fitting(self):
        self.preprocessor.fit_transform(self.training_data)

        result = self.preprocessor.transform(
            [self.training_data[0]]
        )

        self.assertEqual(result.shape[0], 1)

    def test_transform_before_fit_is_rejected(self):
        with self.assertRaises(RuntimeError):
            self.preprocessor.transform(self.training_data)

    def test_missing_numerical_values_are_imputed(self):
        self.training_data[0]["iat_mean"] = None

        result = self.preprocessor.fit_transform(
            self.training_data
        )

        self.assertTrue(np.isfinite(result).all())

    def test_unknown_protocol_is_handled(self):
        self.preprocessor.fit_transform(self.training_data)

        new_row = self.training_data[0].copy()
        new_row["protocol"] = 1

        result = self.preprocessor.transform([new_row])

        self.assertTrue(np.isfinite(result).all())

    def test_missing_required_column_is_rejected(self):
        row = self.training_data[0].copy()
        del row["packet_count"]

        with self.assertRaises(ValueError):
            self.preprocessor.fit_transform([row])

    def test_extra_column_is_rejected(self):
        row = self.training_data[0].copy()
        row["src_ip"] = "192.168.1.10"

        with self.assertRaises(ValueError):
            self.preprocessor.fit_transform([row])

    def test_infinite_values_are_rejected(self):
        row = self.training_data[0].copy()
        row["duration"] = float("inf")

        with self.assertRaises(ValueError):
            self.preprocessor.fit_transform([row])

    def test_feature_names_are_available_after_fit(self):
        self.preprocessor.fit_transform(self.training_data)

        names = self.preprocessor.get_feature_names()

        self.assertGreater(len(names), 0)

    def test_feature_names_before_fit_are_rejected(self):
        with self.assertRaises(RuntimeError):
            self.preprocessor.get_feature_names()

    def test_entirely_missing_numerical_column_is_preserved(self):
        for row in self.training_data:
            row["iat_mean"] = None

        fitted = self.preprocessor.fit_transform(self.training_data)
        names = self.preprocessor.get_feature_names()

        self.assertTrue(np.isfinite(fitted).all())
        self.assertIn("numerical__iat_mean", names)

        new_row = self.training_data[0].copy()
        new_row["iat_mean"] = 0.25
        transformed = self.preprocessor.transform([new_row])

        self.assertEqual(transformed.shape[1], fitted.shape[1])
        self.assertTrue(np.isfinite(transformed).all())

    def test_entirely_missing_categorical_column_is_preserved(self):
        for row in self.training_data:
            row["ip_version"] = None

        fitted = self.preprocessor.fit_transform(self.training_data)
        names = self.preprocessor.get_feature_names()

        self.assertTrue(np.isfinite(fitted).all())
        self.assertTrue(
            any(name.startswith("categorical__ip_version") for name in names)
        )

        new_row = self.training_data[0].copy()
        new_row["ip_version"] = 4
        transformed = self.preprocessor.transform([new_row])

        self.assertEqual(transformed.shape[1], fitted.shape[1])
        self.assertTrue(np.isfinite(transformed).all())


if __name__ == "__main__":
    unittest.main(verbosity=2)
