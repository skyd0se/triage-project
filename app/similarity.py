"""
Historical alert similarity retrieval.

Uses cosine similarity to retrieve historical alerts based on the
existing 164-dimensional feature representation.

This module does not:
- assign or modify triage verdicts;
- use historical labels to make decisions;
- perform clustering;
- fit preprocessing transformers.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
from scipy import sparse
from sklearn.metrics.pairwise import cosine_similarity

from app.feature_adapter import transform_normalized_alert


PROJECT_ROOT = Path(__file__).resolve().parents[1]

FEATURES_PATH = PROJECT_ROOT / "data" / "features.npz"
METADATA_PATH = PROJECT_ROOT / "data" / "features_meta.csv"

DEFAULT_TOP_K = 5

METADATA_COLUMNS = [
    "alert_id",
    "timestamp",
    "rule_id",
    "rule_description",
    "source_ip",
    "gt_category",
    "gt_label",
]


@lru_cache(maxsize=1)
def load_historical_dataset() -> tuple[
    sparse.csr_matrix,
    pd.DataFrame,
]:
    """
    Load the historical feature matrix and corresponding metadata.

    The matrix and metadata must have identical row counts.
    """
    if not FEATURES_PATH.is_file():
        raise FileNotFoundError(
            f"Feature matrix tidak ditemukan: {FEATURES_PATH}"
        )

    if not METADATA_PATH.is_file():
        raise FileNotFoundError(
            f"Feature metadata tidak ditemukan: {METADATA_PATH}"
        )

    X = sparse.load_npz(FEATURES_PATH).tocsr()

    metadata = pd.read_csv(
        METADATA_PATH,
        dtype={"alert_id": "string"},
    )

    missing_columns = [
        column
        for column in METADATA_COLUMNS
        if column not in metadata.columns
    ]

    if missing_columns:
        raise ValueError(
            f"Kolom metadata tidak tersedia: {missing_columns}"
        )

    metadata = metadata[METADATA_COLUMNS].copy()

    if X.shape[0] != len(metadata):
        raise ValueError(
            "Jumlah baris feature matrix dan metadata berbeda: "
            f"{X.shape[0]} != {len(metadata)}"
        )

    if metadata["alert_id"].isna().any():
        raise ValueError(
            "Metadata mengandung alert_id kosong."
        )

    if metadata["alert_id"].duplicated().any():
        raise ValueError(
            "Metadata mengandung alert_id duplikat."
        )

    if not np.isfinite(X.data).all():
        raise ValueError(
            "Historical feature matrix mengandung nilai non-finite."
        )

    return X, metadata


def retrieve_similar_alerts(
    normalized_alert: dict[str, Any],
    top_k: int = DEFAULT_TOP_K,
) -> list[dict[str, Any]]:
    """
    Retrieve the top-k most similar historical alerts.

    Args:
        normalized_alert:
            Alert in the application's normalized schema.

        top_k:
            Maximum number of historical neighbors to return.

    Returns:
        A list of dictionaries containing similarity scores and
        historical metadata.

    Exact self-matches are excluded using alert_id.

    Historical labels are returned only as reference information.
    They must not be interpreted as current triage verdicts.
    """
    if not isinstance(top_k, int) or isinstance(top_k, bool):
        raise TypeError("top_k harus berupa integer.")

    if top_k < 1:
        raise ValueError("top_k harus minimal 1.")

    transformed = transform_normalized_alert(normalized_alert)

    query = transformed["features"].tocsr()

    if query.shape[0] != 1:
        raise ValueError(
            "Query harus memiliki tepat satu baris."
        )

    X, metadata = load_historical_dataset()

    if query.shape[1] != X.shape[1]:
        raise ValueError(
            "Dimensi query dan historical matrix berbeda: "
            f"{query.shape[1]} != {X.shape[1]}"
        )

    query_norm = float(
        np.sqrt(query.multiply(query).sum())
    )

    if not np.isfinite(query_norm) or query_norm == 0:
        return []

    # Cosine similarity normalizes vectors internally.
    # The saved historical matrix remains unchanged.
    scores = cosine_similarity(
        query,
        X,
        dense_output=True,
    ).ravel()

    if not np.isfinite(scores).all():
        raise ValueError(
            "Similarity calculation menghasilkan nilai non-finite."
        )

    query_alert_id = normalized_alert.get("alert_id")

    if query_alert_id is not None:
        query_alert_id = str(query_alert_id)

        self_match = (
            metadata["alert_id"].astype(str) == query_alert_id
        ).to_numpy()

        scores[self_match] = -np.inf

    # Stable sorting preserves historical row order for tied scores.
    ranked_indices = np.argsort(
        -scores,
        kind="stable",
    )

    results: list[dict[str, Any]] = []

    for index in ranked_indices:
        if not np.isfinite(scores[index]):
            continue

        row = metadata.iloc[index]

        results.append({
            "similarity": float(scores[index]),
            "historical_alert_id": str(row["alert_id"]),
            "timestamp": str(row["timestamp"]),
            "rule_id": str(row["rule_id"]),
            "rule_description": str(row["rule_description"]),
            "source_ip": (
                None
                if pd.isna(row["source_ip"])
                else str(row["source_ip"])
            ),
            "historical_category": (
                None
                if pd.isna(row["gt_category"])
                else str(row["gt_category"])
            ),
            "historical_label": (
                None
                if pd.isna(row["gt_label"])
                else str(row["gt_label"])
            ),
        })

        if len(results) >= top_k:
            break

    return results
