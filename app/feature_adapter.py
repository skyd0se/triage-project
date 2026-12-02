"""
Runtime feature adapter for normalized Wazuh alerts.

Converts normalized Wazuh alerts into the historical flat feature
schema and transforms them using previously fitted artifacts.

This module does not assign verdicts or perform clustering.
"""

from __future__ import annotations

import math
from functools import lru_cache
from pathlib import Path
from typing import Any

from scipy import sparse

from lab.generator import feature_engineering as fe


PROJECT_ROOT = Path(__file__).resolve().parents[1]
ARTIFACTS_PATH = (
    PROJECT_ROOT / "data" / "preprocessing_artifacts.joblib"
)

FEATURE_FIELDS = (
    "rule_description",
    "rule_id",
    "win_event_id",
    "decoder_name",
    "http_status",
    "rule_level",
    "firedtimes",
    "mitre_id",
)


def _get_nested(data: dict[str, Any], *keys: str) -> Any:
    """Safely retrieve a value from nested dictionaries."""
    current: Any = data

    for key in keys:
        if not isinstance(current, dict):
            return None
        current = current.get(key)

    return current


def _normalize_numeric_category(value: Any) -> str | None:
    """
    Normalize numeric categorical values to match historical float strings.

    Historical win_event_id and http_status values were fitted from
    float64 columns, producing categories such as "4625.0" and "404.0".

    Numeric runtime values are converted to the same representation.
    Non-numeric strings are preserved after trimming.
    Missing and non-finite values become None.
    """
    if value is None:
        return None

    if isinstance(value, bool):
        return str(value)

    if isinstance(value, str):
        value = value.strip()
        if not value:
            return None

    try:
        numeric_value = float(value)
    except (TypeError, ValueError, OverflowError):
        return str(value).strip()

    if not math.isfinite(numeric_value):
        return None

    return str(numeric_value)


def _is_available(value: Any) -> bool:
    """Check whether a field contains a non-empty value."""
    if value is None:
        return False

    if isinstance(value, str):
        return bool(value.strip())

    if isinstance(value, (list, tuple, set)):
        return len(value) > 0

    return True


def _normalize_mitre_ids(value: Any) -> str:
    """Convert MITRE IDs into comma-separated text."""
    if value is None:
        return ""

    if isinstance(value, str):
        return value.strip()

    if isinstance(value, (list, tuple, set)):
        return ",".join(
            str(item).strip()
            for item in value
            if item is not None and str(item).strip()
        )

    return ""


def adapt_normalized_alert(
    alert: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any]]:
    """
    Convert one normalized alert into the historical feature schema.

    Returns:
        feature_input: flat feature dictionary.
        input_quality: field availability metadata.
    """
    if not isinstance(alert, dict):
        raise TypeError("Normalized alert harus berupa dict.")

    mitre_object = _get_nested(alert, "rule", "mitre")
    mitre_raw = (
        mitre_object.get("id")
        if isinstance(mitre_object, dict)
        else None
    )

    feature_input = {
        "rule_description": _get_nested(
            alert, "rule", "description"
        ),
        "rule_id": _get_nested(alert, "rule", "id"),
        "win_event_id": _normalize_numeric_category(
            _get_nested(
                alert, "data", "win", "system", "eventID"
            )
        ),
        "decoder_name": _get_nested(
            alert, "decoder", "name"
        ),
        "http_status": _normalize_numeric_category(
            _get_nested(alert, "data", "id")
        ),
        "rule_level": _get_nested(alert, "rule", "level"),
        "firedtimes": _get_nested(
            alert, "rule", "firedtimes"
        ),
        "mitre_id": _normalize_mitre_ids(mitre_raw),
    }

    field_availability = {
        field: _is_available(value)
        for field, value in feature_input.items()
    }

    missing_fields = [
        field
        for field, available in field_availability.items()
        if not available
    ]

    input_quality = {
        **field_availability,
        "available_fields": sum(field_availability.values()),
        "total_fields": len(FEATURE_FIELDS),
        "missing_fields": missing_fields,
        "unknown_mitre_ids": [],
    }

    return feature_input, input_quality


@lru_cache(maxsize=1)
def load_feature_artifacts() -> dict[str, Any]:
    """Load the existing fitted preprocessing artifacts once."""
    if not ARTIFACTS_PATH.is_file():
        raise FileNotFoundError(
            f"Preprocessing artifacts tidak ditemukan: {ARTIFACTS_PATH}"
        )

    return fe.load_artifacts(path=ARTIFACTS_PATH)


def _find_unknown_mitre_ids(
    feature_input: dict[str, Any],
    artifacts: dict[str, Any],
) -> list[str]:
    """Identify MITRE IDs absent from the historical vocabulary."""
    mitre_ids = fe.parse_mitre_values(
        feature_input.get("mitre_id")
    )

    known_ids = set(
        artifacts["mitre"].classes_.tolist()
    )

    return sorted(set(mitre_ids) - known_ids)


def sparse_data_is_finite(
    matrix: sparse.csr_matrix,
) -> bool:
    """Check whether stored sparse values are finite."""
    import numpy as np

    return bool(np.isfinite(matrix.data).all())


def transform_normalized_alert(
    alert: dict[str, Any],
) -> dict[str, Any]:
    """
    Adapt and transform one normalized Wazuh alert.

    Returns:
        features: 1 x N CSR matrix.
        feature_input: flat input dictionary.
        input_quality: availability and vocabulary metadata.
    """
    feature_input, input_quality = adapt_normalized_alert(alert)
    artifacts = load_feature_artifacts()

    input_quality["unknown_mitre_ids"] = (
        _find_unknown_mitre_ids(feature_input, artifacts)
    )

    features = fe.transform_alert(
        feature_input,
        artifacts,
    )

    if not sparse.isspmatrix_csr(features):
        raise TypeError(
            "Hasil transformasi harus berupa sparse CSR matrix."
        )

    if features.shape[0] != 1:
        raise ValueError(
            "Transformasi harus menghasilkan tepat satu baris."
        )

    expected_features = len(artifacts["feature_names"])

    if features.shape[1] != expected_features:
        raise ValueError(
            "Jumlah fitur tidak sesuai dengan preprocessing artifacts."
        )

    if not sparse_data_is_finite(features):
        raise ValueError(
            "Hasil transformasi mengandung nilai non-finite."
        )

    return {
        "features": features,
        "feature_input": feature_input,
        "input_quality": input_quality,
    }
