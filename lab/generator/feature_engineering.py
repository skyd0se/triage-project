"""
Reusable feature engineering for the Alert-Triage Decision-Support Tool.

Historical fitting:
    python3 feature_engineering.py

Runtime transformation:
    from feature_engineering import load_artifacts, transform_alert

The fitted transformers and feature order are persisted in:
    ../../data/preprocessing_artifacts.joblib
"""

from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import scipy.sparse as sp

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.preprocessing import (
    OneHotEncoder,
    StandardScaler,
    MultiLabelBinarizer,
)


# ============================================================
# CONFIGURATION
# ============================================================

INPUT_FILE = Path("../../data/labeled_dataset_clean.csv")
FEATURES_OUT = Path("../../data/features.npz")
META_OUT = Path("../../data/features_meta.csv")
NAMES_OUT = Path("../../data/feature_names.txt")
ARTIFACTS_OUT = Path("../../data/preprocessing_artifacts.joblib")

ARTIFACT_VERSION = 1

CATEGORICAL_COLUMNS = [
    "rule_id",
    "win_event_id",
    "decoder_name",
    "http_status",
]

NUMERIC_COLUMNS = [
    "rule_level",
    "firedtimes",
]

TEMPORAL_FEATURES = {
    "time_since_prev_same_src",
    "count_same_src_last_60s",
    "count_same_src_last_300s",
}

TFIDF_CONFIG = {
    "max_features": 150,
    "ngram_range": (1, 2),
    "lowercase": True,
    "token_pattern": r"(?u)\b[a-zA-Z][a-zA-Z\-]+\b",
}


# ============================================================
# INPUT PREPARATION
# ============================================================

def prepare_feature_input(data):
    """
    Prepare input columns shared by historical fitting and
    runtime transformation.

    Missing optional fields are represented consistently.
    This function does not fit any transformer.
    """
    if isinstance(data, dict):
        df = pd.DataFrame([data])
    elif isinstance(data, list):
        if not all(isinstance(item, dict) for item in data):
            raise TypeError(
                "Semua elemen input list harus berupa dict."
            )
        df = pd.DataFrame(data)
    elif isinstance(data, pd.DataFrame):
        df = data.copy()
    else:
        raise TypeError(
            "Input harus berupa dict, list[dict], "
            "atau pandas DataFrame."
        )

    required_columns = (
        ["rule_description"]
        + CATEGORICAL_COLUMNS
        + NUMERIC_COLUMNS
        + ["mitre_id"]
    )

    for column in required_columns:
        if column not in df.columns:
            df[column] = np.nan

    df["rule_description"] = (
        df["rule_description"]
        .fillna("")
        .astype(str)
    )

    for column in CATEGORICAL_COLUMNS:
        df[column] = (
            df[column]
            .fillna("__missing__")
            .astype(str)
        )

    for column in NUMERIC_COLUMNS:
        df[column] = pd.to_numeric(
            df[column],
            errors="coerce",
        ).fillna(0)

    return df


def parse_mitre_values(value):
    """Convert comma-separated MITRE IDs into a list."""
    if pd.isna(value):
        return []

    return [
        item.strip()
        for item in str(value).split(",")
        if item.strip()
    ]


# ============================================================
# TRANSFORM USING FITTED ARTIFACTS
# ============================================================

def transform_with_artifacts(data, artifacts):
    """
    Transform one or more alerts using previously fitted
    transformers. This function never calls fit or fit_transform.
    """
    if artifacts.get("artifact_version") != ARTIFACT_VERSION:
        raise ValueError(
            "Versi preprocessing artifact tidak didukung."
        )

    df = prepare_feature_input(data)

    # 1. Text
    X_text = artifacts["tfidf"].transform(
        df["rule_description"]
    )

    # 2. Categorical
    categorical_values = df[CATEGORICAL_COLUMNS]

    X_categorical = artifacts["onehot"].transform(
        categorical_values
    )

    # 3. MITRE multi-label
    mitre_lists = df["mitre_id"].apply(
        parse_mitre_values
    )

    X_mitre = artifacts["mitre"].transform(
        mitre_lists
    )

    # 4. Numeric
    X_numeric = sp.csr_matrix(
        artifacts["scaler"].transform(
            df[NUMERIC_COLUMNS].values
        )
    )

    X = sp.hstack(
        [
            X_text,
            X_categorical,
            X_mitre,
            X_numeric,
        ],
        format="csr",
        dtype=np.float64,
    )

    expected_features = len(artifacts["feature_names"])

    if X.shape[1] != expected_features:
        raise ValueError(
            "Dimensi hasil transformasi tidak sesuai: "
            f"{X.shape[1]} != {expected_features}"
        )

    return X


def load_artifacts(path=ARTIFACTS_OUT):
    """Load previously fitted preprocessing artifacts."""
    artifacts = joblib.load(path)

    if artifacts.get("artifact_version") != ARTIFACT_VERSION:
        raise ValueError(
            "Versi preprocessing artifact tidak cocok."
        )

    return artifacts


def transform_alert(alert, artifacts):
    """
    Transform one alert.

    Accepts a dict or one-row DataFrame.
    Returns a 1 x N sparse CSR matrix.
    """
    X = transform_with_artifacts(alert, artifacts)

    if X.shape[0] != 1:
        raise ValueError(
            "transform_alert hanya menerima satu alert."
        )

    return X


def transform_alerts(alerts, artifacts):
    """
    Transform multiple alerts.

    Accepts a list of dicts or a DataFrame.
    Returns an M x N sparse CSR matrix.
    """
    return transform_with_artifacts(alerts, artifacts)


# ============================================================
# HISTORICAL FITTING
# ============================================================

def fit_preprocessing(data):
    """
    Fit preprocessing transformers on historical data.

    Returns:
        X: sparse feature matrix
        artifacts: fitted transformer bundle
    """
    df = prepare_feature_input(data)

    # 1. TF-IDF
    tfidf = TfidfVectorizer(**TFIDF_CONFIG)

    X_text = tfidf.fit_transform(
        df["rule_description"]
    )

    names_text = [
        f"tfidf__{term}"
        for term in tfidf.get_feature_names_out()
    ]

    # 2. One-hot categorical encoding
    onehot = OneHotEncoder(
        handle_unknown="ignore",
        sparse_output=True,
        dtype=np.float64,
    )

    X_categorical = onehot.fit_transform(
        df[CATEGORICAL_COLUMNS]
    ).tocsr()

    names_categorical = []

    for column, categories in zip(
        CATEGORICAL_COLUMNS,
        onehot.categories_,
    ):
        prefix = {
            "rule_id": "rule_id",
            "win_event_id": "win_event_id",
            "decoder_name": "decoder",
            "http_status": "http_status",
        }[column]

        names_categorical.extend(
            f"{prefix}_{category}"
            for category in categories
        )

    # 3. MITRE multi-label encoding
    mitre = MultiLabelBinarizer(
        sparse_output=True,
    )

    mitre_lists = df["mitre_id"].apply(
        parse_mitre_values
    )

    X_mitre = mitre.fit_transform(
        mitre_lists
    ).tocsr()

    names_mitre = [
        f"mitre__{item}"
        for item in mitre.classes_
    ]

    # 4. Numeric scaling
    scaler = StandardScaler()

    X_numeric = sp.csr_matrix(
        scaler.fit_transform(
            df[NUMERIC_COLUMNS].values
        )
    )

    names_numeric = list(NUMERIC_COLUMNS)

    # 5. Assemble matrix
    X = sp.hstack(
        [
            X_text,
            X_categorical,
            X_mitre,
            X_numeric,
        ],
        format="csr",
        dtype=np.float64,
    )

    feature_names = (
        names_text
        + names_categorical
        + names_mitre
        + names_numeric
    )

    if X.shape[1] != len(feature_names):
        raise ValueError(
            "Jumlah kolom matriks tidak cocok dengan nama fitur."
        )

    if set(feature_names).intersection(TEMPORAL_FEATURES):
        raise ValueError(
            "Fitur temporal tidak boleh masuk ke matriks."
        )

    if names_numeric != ["rule_level", "firedtimes"]:
        raise ValueError(
            f"Fitur numerik tidak sesuai: {names_numeric}"
        )

    artifacts = {
        "artifact_version": ARTIFACT_VERSION,
        "tfidf_config": TFIDF_CONFIG,
        "categorical_columns": CATEGORICAL_COLUMNS,
        "numeric_columns": NUMERIC_COLUMNS,
        "tfidf": tfidf,
        "onehot": onehot,
        "mitre": mitre,
        "scaler": scaler,
        "feature_names": feature_names,
        "feature_groups": {
            "tfidf": names_text,
            "categorical": names_categorical,
            "mitre": names_mitre,
            "numeric": names_numeric,
        },
    }

    return X, artifacts


# ============================================================
# HISTORICAL DATASET BUILD
# ============================================================

def main():
    if not INPUT_FILE.exists():
        raise FileNotFoundError(
            f"Dataset tidak ditemukan: {INPUT_FILE}"
        )

    df = pd.read_csv(
        INPUT_FILE,
        dtype={"alert_id": "string"},
    )

    # Validate alert identity.
    if "alert_id" not in df.columns:
        raise ValueError(
            "Kolom alert_id tidak ditemukan."
        )

    if (
        df["alert_id"].isna().any()
        or df["alert_id"].str.strip().eq("").any()
    ):
        raise ValueError(
            "Dataset memiliki alert_id kosong."
        )

    if df["alert_id"].duplicated().any():
        raise ValueError(
            "Dataset memiliki alert_id duplikat."
        )

    # Stable timestamp ordering.
    df["timestamp"] = pd.to_datetime(
        df["timestamp"],
        format="mixed",
    )

    df = df.sort_values(
        "timestamp",
        kind="mergesort",
    ).reset_index(drop=True)

    print(f"Loaded {len(df)} baris dari {INPUT_FILE}")

    # Metadata source IP.
    df["source_ip"] = df["srcip"].fillna(
        df["win_src_ip"]
    )

    n_no_src = int(df["source_ip"].isna().sum())

    if n_no_src:
        print(
            f"Peringatan: {n_no_src} baris tidak memiliki "
            "source_ip. Metadata diisi __no_source__."
        )

    df["source_ip"] = df["source_ip"].fillna(
        "__no_source__"
    )

    # Fit historical transformers.
    X, artifacts = fit_preprocessing(df)

    print(
        f"TF-IDF: "
        f"{len(artifacts['feature_groups']['tfidf'])} fitur"
    )

    print(
        "Kategorikal: "
        f"{len(artifacts['feature_groups']['categorical'])} fitur"
    )

    print(
        f"MITRE: {len(artifacts['feature_groups']['mitre'])} fitur"
    )

    print(
        f"Numerik: {len(artifacts['feature_groups']['numeric'])} fitur"
    )

    # Historical metadata.
    meta = df[
        [
            "alert_id",
            "timestamp",
            "rule_id",
            "rule_description",
            "source_ip",
            "gt_category",
            "gt_label",
        ]
    ].copy()

    if len(meta) != X.shape[0]:
        raise ValueError(
            "Jumlah metadata tidak sama dengan jumlah baris matriks."
        )

    if not meta["alert_id"].is_unique:
        raise ValueError(
            "alert_id pada metadata tidak unik."
        )

    # Persist outputs.
    sp.save_npz(FEATURES_OUT, X)
    meta.to_csv(META_OUT, index=False)

    with open(NAMES_OUT, "w", encoding="utf-8") as file:
        file.write("\n".join(artifacts["feature_names"]))

    joblib.dump(
        artifacts,
        ARTIFACTS_OUT,
    )

    # Verify saved artifact can transform historical data.
    loaded_artifacts = load_artifacts(ARTIFACTS_OUT)

    X_check = transform_with_artifacts(
        df,
        loaded_artifacts,
    )

    if X_check.shape != X.shape:
        raise ValueError(
            "Dimensi hasil transformasi ulang tidak cocok."
        )

    difference = X - X_check

    max_difference = (
        float(np.max(np.abs(difference.data)))
        if difference.nnz
        else 0.0
    )

    if max_difference > 1e-10:
        raise ValueError(
            "Transformasi ulang historis tidak identik. "
            f"Max difference: {max_difference}"
        )

    print("\n=== OUTPUT ===")
    print(f"Feature matrix : {X.shape}")
    print(f"Metadata       : {len(meta)} baris")
    print(f"Feature names  : {len(artifacts['feature_names'])}")
    print(f"Artifacts      : {ARTIFACTS_OUT}")

    print("\n=== FEATURE GROUPS ===")
    for group, names in artifacts["feature_groups"].items():
        print(f"{group:14s}: {len(names)}")

    print("\n=== REUSABILITY SELF-TEST ===")
    print(f"Transform shape: {X_check.shape}")
    print(f"Max difference : {max_difference:.12g}")
    print("Historical transform consistency: PASS")

    print("\nFeature engineering selesai.")


if __name__ == "__main__":
    main()
