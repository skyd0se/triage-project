
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import numpy as np
import pandas as pd
from scipy import sparse

from app import similarity


class LoadHistoricalDatasetTests(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name)

        self.features_path = self.root / "features.npz"
        self.metadata_path = self.root / "features_meta.csv"

        self.valid_metadata = pd.DataFrame({
            "alert_id": ["alert-001", "alert-002"],
            "timestamp": [
                "2026-10-10T02:00:00",
                "2026-10-10T02:01:00",
            ],
            "rule_id": ["31101", "31102"],
            "rule_description": ["Example one", "Example two"],
            "source_ip": ["192.0.2.1", "192.0.2.2"],
            "gt_category": ["web_attack", "benign_web"],
            "gt_label": ["Notify", "FP"],
        })

        self.valid_matrix = sparse.csr_matrix(
            np.array([
                [1.0, 0.0, 0.0],
                [0.0, 1.0, 0.0],
            ])
        )

        self.write_valid_dataset()

        self.features_patch = patch.object(
            similarity,
            "FEATURES_PATH",
            self.features_path,
        )
        self.metadata_patch = patch.object(
            similarity,
            "METADATA_PATH",
            self.metadata_path,
        )

        self.features_patch.start()
        self.metadata_patch.start()

        similarity.load_historical_dataset.cache_clear()

    def tearDown(self):
        similarity.load_historical_dataset.cache_clear()

        self.features_patch.stop()
        self.metadata_patch.stop()

        self.temp_dir.cleanup()

    def write_valid_dataset(self):
        sparse.save_npz(
            self.features_path,
            self.valid_matrix,
        )

        self.valid_metadata.to_csv(
            self.metadata_path,
            index=False,
        )

    def test_missing_feature_matrix(self):
        self.features_path.unlink()

        with self.assertRaisesRegex(
            FileNotFoundError,
            "Feature matrix tidak ditemukan",
        ):
            similarity.load_historical_dataset()

    def test_missing_metadata_file(self):
        self.metadata_path.unlink()

        with self.assertRaisesRegex(
            FileNotFoundError,
            "Feature metadata tidak ditemukan",
        ):
            similarity.load_historical_dataset()

    def test_missing_required_metadata_column(self):
        metadata = self.valid_metadata.drop(columns=["gt_label"])

        metadata.to_csv(
            self.metadata_path,
            index=False,
        )

        with self.assertRaisesRegex(
            ValueError,
            "Kolom metadata tidak tersedia",
        ):
            similarity.load_historical_dataset()

    def test_feature_and_metadata_row_count_mismatch(self):
        self.valid_metadata.iloc[:1].to_csv(
            self.metadata_path,
            index=False,
        )

        with self.assertRaisesRegex(
            ValueError,
            "Jumlah baris feature matrix dan metadata berbeda",
        ):
            similarity.load_historical_dataset()

    def test_empty_alert_id(self):
        metadata = self.valid_metadata.copy()
        metadata.loc[0, "alert_id"] = pd.NA

        metadata.to_csv(
            self.metadata_path,
            index=False,
        )

        with self.assertRaisesRegex(
            ValueError,
            "Metadata mengandung alert_id kosong",
        ):
            similarity.load_historical_dataset()

    def test_duplicate_alert_id(self):
        metadata = self.valid_metadata.copy()
        metadata.loc[1, "alert_id"] = "alert-001"

        metadata.to_csv(
            self.metadata_path,
            index=False,
        )

        with self.assertRaisesRegex(
            ValueError,
            "Metadata mengandung alert_id duplikat",
        ):
            similarity.load_historical_dataset()

    def test_non_finite_feature_matrix(self):
        matrix = sparse.csr_matrix(
            np.array([
                [1.0, np.nan, 0.0],
                [0.0, 1.0, 0.0],
            ])
        )

        sparse.save_npz(
            self.features_path,
            matrix,
        )

        with self.assertRaisesRegex(
            ValueError,
            "Historical feature matrix mengandung nilai non-finite",
        ):
            similarity.load_historical_dataset()


if __name__ == "__main__":
    unittest.main()
