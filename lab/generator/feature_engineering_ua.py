from pathlib import Path
from urllib.parse import unquote_plus

import joblib
import numpy as np
import pandas as pd
import scipy.sparse as sp


ROOT = Path(__file__).resolve().parents[2]

SOURCE_PATH = ROOT / "data/labeled_dataset_clean.csv"
E0_MATRIX_PATH = ROOT / "data/features.npz"
E0_META_PATH = ROOT / "data/features_meta.csv"

E1_MATRIX_PATH = ROOT / "data/features_ua.npz"
E1_META_PATH = ROOT / "data/features_meta_ua.csv"
E1_ARTIFACT_PATH = ROOT / "data/preprocessing_artifacts_ua.joblib"

UA_CATEGORIES = [
    "__missing__",
    "python_requests",
    "dirb",
    "gobuster",
    "nmap",
    "firefox",
]


def map_user_agent(value):
    if pd.isna(value) or not str(value).strip():
        return "__missing__"

    ua = unquote_plus(str(value)).strip().lower()

    if "python-requests/" in ua:
        return "python_requests"
    if "dirb" in ua:
        return "dirb"
    if "gobuster/" in ua:
        return "gobuster"
    if "nmap scripting engine" in ua:
        return "nmap"
    if "firefox/" in ua:
        return "firefox"

    return "__other__"


def main():
    print("=== LOAD E0 AND SOURCE DATA ===")

    source = pd.read_csv(
        SOURCE_PATH,
        dtype={"alert_id": "string"},
    )

    metadata = pd.read_csv(
        E0_META_PATH,
        dtype={"alert_id": "string"},
    )

    X_e0 = sp.load_npz(E0_MATRIX_PATH).tocsr()

    print("Source shape:", source.shape)
    print("E0 metadata shape:", metadata.shape)
    print("E0 matrix shape:", X_e0.shape)

    if X_e0.shape[0] != len(metadata):
        raise ValueError("E0 matrix rows do not match metadata rows.")

    if source["alert_id"].isna().any():
        raise ValueError("Source contains missing alert_id.")

    if metadata["alert_id"].isna().any():
        raise ValueError("E0 metadata contains missing alert_id.")

    if not source["alert_id"].is_unique:
        raise ValueError("Source alert_id is not unique.")

    if not metadata["alert_id"].is_unique:
        raise ValueError("E0 metadata alert_id is not unique.")

    print("\n=== ALIGN USER-AGENT BY ALERT ID ===")

    source_ua = source[["alert_id", "user_agent"]]

    aligned = metadata[["alert_id"]].merge(
        source_ua,
        on="alert_id",
        how="left",
        validate="one_to_one",
        indicator=True,
        sort=False,
    )

    merge_counts = aligned["_merge"].value_counts()

    print(merge_counts.to_string())

    if not aligned["_merge"].eq("both").all():
        raise ValueError("Some E0 metadata IDs have no source match.")

    if not aligned["alert_id"].reset_index(drop=True).equals(
        metadata["alert_id"].reset_index(drop=True)
    ):
        raise ValueError("Alert ID order changed during alignment.")

    aligned["ua_family"] = aligned["user_agent"].map(map_user_agent)

    print("\n=== UA FAMILY DISTRIBUTION ===")
    print(aligned["ua_family"].value_counts().to_string())

    unknown = sorted(
        set(aligned["ua_family"].unique()) - set(UA_CATEGORIES)
    )

    if unknown:
        raise ValueError(
            f"Unrecognized UA families found: {unknown}"
        )

    print("\n=== BUILD ONE-HOT UA MATRIX ===")

    category_to_index = {
        category: index
        for index, category in enumerate(UA_CATEGORIES)
    }

    row_indices = np.arange(len(aligned))
    col_indices = aligned["ua_family"].map(
        category_to_index
    ).to_numpy()

    X_ua = sp.csr_matrix(
        (
            np.ones(len(aligned), dtype=np.float64),
            (row_indices, col_indices),
        ),
        shape=(len(aligned), len(UA_CATEGORIES)),
        dtype=np.float64,
    )

    if not np.all(np.asarray(X_ua.sum(axis=1)).ravel() == 1):
        raise ValueError(
            "Each row must have exactly one active UA feature."
        )

    print("UA matrix shape:", X_ua.shape)
    print("UA feature order:", UA_CATEGORIES)

    print("\n=== APPEND TO E0 ===")

    X_e1 = sp.hstack(
        [X_e0, X_ua],
        format="csr",
        dtype=np.float64,
    )

    if X_e1.shape != (
        X_e0.shape[0],
        X_e0.shape[1] + len(UA_CATEGORIES),
    ):
        raise ValueError("Unexpected E1 matrix dimensions.")

    baseline_difference = X_e1[:, :X_e0.shape[1]] - X_e0

    if baseline_difference.nnz != 0:
        raise ValueError(
            "E1 baseline feature block differs from E0."
        )

    print("E1 matrix shape:", X_e1.shape)
    print("Baseline block exact match: PASS")

    print("\n=== BUILD E1 METADATA ===")

    metadata_e1 = metadata.copy()
    metadata_e1["ua_family"] = aligned["ua_family"].to_numpy()

    if not metadata_e1["alert_id"].equals(metadata["alert_id"]):
        raise ValueError("E1 metadata alert_id order differs from E0.")

    if not metadata_e1["gt_category"].equals(metadata["gt_category"]):
        raise ValueError("E1 metadata category differs from E0.")

    print("E1 metadata shape:", metadata_e1.shape)
    print("Metadata row order preserved: PASS")

    artifacts = {
        "artifact_version": 1,
        "experiment": "E1_user_agent_family",
        "baseline_artifact": "preprocessing_artifacts.joblib",
        "baseline_feature_count": int(X_e0.shape[1]),
        "baseline_matrix": "features.npz",
        "ua_categories": UA_CATEGORIES,
        "ua_feature_names": [
            f"ua_family_{category}"
            for category in UA_CATEGORIES
        ],
        "ua_mapping": {
            "python-requests/": "python_requests",
            "dirb": "dirb",
            "gobuster/": "gobuster",
            "nmap scripting engine": "nmap",
            "firefox/": "firefox",
            "missing_or_empty": "__missing__",
            "unrecognized": "__other__",
            "decoding": "urllib.parse.unquote_plus",
        },
        "total_feature_count": int(X_e1.shape[1]),
        "total_rows": int(X_e1.shape[0]),
    }

    print("\n=== SAVE E1 ARTIFACTS ===")

    sp.save_npz(E1_MATRIX_PATH, X_e1)
    metadata_e1.to_csv(E1_META_PATH, index=False)
    joblib.dump(artifacts, E1_ARTIFACT_PATH)

    print("Saved:", E1_MATRIX_PATH.relative_to(ROOT))
    print("Saved:", E1_META_PATH.relative_to(ROOT))
    print("Saved:", E1_ARTIFACT_PATH.relative_to(ROOT))

    print("\n=== FINAL VALIDATION ===")

    X_check = sp.load_npz(E1_MATRIX_PATH)
    meta_check = pd.read_csv(
        E1_META_PATH,
        dtype={"alert_id": "string"},
    )
    artifacts_check = joblib.load(E1_ARTIFACT_PATH)

    assert X_check.shape == (1962, 170)
    assert len(meta_check) == 1962
    assert meta_check["alert_id"].equals(metadata["alert_id"])
    assert artifacts_check["total_feature_count"] == 170
    assert artifacts_check["ua_categories"] == UA_CATEGORIES

    print("Matrix shape:", X_check.shape)
    print("Metadata shape:", meta_check.shape)
    print("Artifact feature count:", artifacts_check["total_feature_count"])
    print("Final validation: PASS")


if __name__ == "__main__":
    main()
