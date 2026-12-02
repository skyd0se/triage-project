"""Compare E0 and E1 using identical leave-one-out similarity evaluation."""

import json
import sys
from pathlib import Path

import numpy as np
import pandas as pd
import scipy.sparse as sp
from sklearn.metrics.pairwise import cosine_similarity

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

E0_MATRIX_PATH = PROJECT_ROOT / "data" / "features.npz"
E0_META_PATH = PROJECT_ROOT / "data" / "features_meta.csv"

E1_MATRIX_PATH = PROJECT_ROOT / "data" / "features_ua.npz"
E1_META_PATH = PROJECT_ROOT / "data" / "features_meta_ua.csv"

OUTPUT_PATH = (
    PROJECT_ROOT
    / "reports"
    / "similarity_evaluation_e0_vs_e1.csv"
)
SUMMARY_PATH = (
    PROJECT_ROOT
    / "reports"
    / "similarity_evaluation_e0_vs_e1_summary.csv"
)

K_VALUES = (1, 3, 5)
EXCLUDED_CATEGORY = "unmatched"


def load_and_validate():
    print("=== LOAD E0 AND E1 ===")

    X_e0 = sp.load_npz(E0_MATRIX_PATH).tocsr()
    X_e1 = sp.load_npz(E1_MATRIX_PATH).tocsr()

    meta_e0 = pd.read_csv(
        E0_META_PATH,
        dtype={"alert_id": "string"},
    )
    meta_e1 = pd.read_csv(
        E1_META_PATH,
        dtype={"alert_id": "string"},
    )

    print("E0 matrix:", X_e0.shape)
    print("E1 matrix:", X_e1.shape)
    print("E0 metadata:", meta_e0.shape)
    print("E1 metadata:", meta_e1.shape)

    if X_e0.shape[0] != len(meta_e0):
        raise ValueError("E0 matrix/metadata row mismatch.")

    if X_e1.shape[0] != len(meta_e1):
        raise ValueError("E1 matrix/metadata row mismatch.")

    if X_e0.shape[0] != X_e1.shape[0]:
        raise ValueError("E0 and E1 row counts differ.")

    if X_e1.shape[1] <= X_e0.shape[1]:
        raise ValueError("E1 does not contain additional features.")

    required_columns = {"alert_id", "gt_category", "ua_family"}

    if not required_columns.issubset(meta_e1.columns):
        raise ValueError("E1 metadata is missing required columns.")

    if not {"alert_id", "gt_category"}.issubset(meta_e0.columns):
        raise ValueError("E0 metadata is missing required columns.")

    if not meta_e0["alert_id"].is_unique:
        raise ValueError("E0 alert_id is not unique.")

    if not meta_e1["alert_id"].is_unique:
        raise ValueError("E1 alert_id is not unique.")

    if not meta_e0["alert_id"].equals(meta_e1["alert_id"]):
        raise ValueError("E0/E1 alert_id order differs.")

    if not meta_e0["gt_category"].equals(meta_e1["gt_category"]):
        raise ValueError("E0/E1 ground-truth category differs.")

    baseline_difference = X_e1[:, :X_e0.shape[1]] - X_e0

    if baseline_difference.nnz != 0:
        raise ValueError("E1 baseline feature block differs from E0.")

    if not np.isfinite(X_e0.data).all():
        raise ValueError("E0 contains non-finite feature values.")

    if not np.isfinite(X_e1.data).all():
        raise ValueError("E1 contains non-finite feature values.")

    if meta_e1["ua_family"].isna().any():
        raise ValueError("E1 contains missing UA family labels.")

    print("Alert ID alignment: PASS")
    print("Ground-truth alignment: PASS")
    print("E1 baseline block exact match: PASS")
    print("Finite feature values: PASS")

    return X_e0, X_e1, meta_e0


def evaluate(X, categories, alert_ids):
    query_indices = np.flatnonzero(
        categories != EXCLUDED_CATEGORY
    )

    records = []

    for query_index in query_indices:
        query_category = categories[query_index]
        query_id = alert_ids[query_index]

        scores = cosine_similarity(
            X[query_index],
            X,
            dense_output=True,
        ).ravel()

        scores[alert_ids == query_id] = -np.inf

        ranked_indices = np.argsort(
            -scores,
            kind="stable",
        )

        top_indices = [
            index
            for index in ranked_indices
            if np.isfinite(scores[index])
        ][:max(K_VALUES)]

        neighbor_categories = categories[top_indices]
        neighbor_ids = alert_ids[top_indices]

        record = {
            "alert_id": query_id,
            "gt_category": query_category,
        }

        for k in K_VALUES:
            selected = neighbor_categories[:k]
            relevant = int(np.sum(selected == query_category))
            record[f"precision_at_{k}"] = relevant / k

        record["top5_ids"] = neighbor_ids.tolist()

        records.append(record)

    return pd.DataFrame(records)


def build_summary(results):
    metric_columns = [
        f"precision_at_{k}" for k in K_VALUES
    ]

    rows = []

    def add_summary(scope, subset, category_means=None):
        row = {
            "scope": scope,
            "query_count": len(subset),
        }

        for metric in metric_columns:
            row[f"e0_{metric}"] = subset[f"e0_{metric}"].mean()
            row[f"e1_{metric}"] = subset[f"e1_{metric}"].mean()
            row[f"delta_{metric}"] = (
                row[f"e1_{metric}"] - row[f"e0_{metric}"]
            )

        row["top5_exact_agreement"] = (
            subset["top5_exact_agreement"].mean()
        )
        row["top5_overlap_mean"] = (
            subset["top5_overlap"].mean()
        )

        rows.append(row)

    for category, subset in results.groupby("gt_category", sort=True):
        add_summary(category, subset)

    category_summary = pd.DataFrame(rows)

    macro_row = {
        "scope": "MACRO",
        "query_count": len(results),
    }

    for metric in metric_columns:
        macro_row[f"e0_{metric}"] = (
            category_summary[f"e0_{metric}"].mean()
        )
        macro_row[f"e1_{metric}"] = (
            category_summary[f"e1_{metric}"].mean()
        )
        macro_row[f"delta_{metric}"] = (
            macro_row[f"e1_{metric}"] - macro_row[f"e0_{metric}"]
        )

    macro_row["top5_exact_agreement"] = (
        category_summary["top5_exact_agreement"].mean()
    )
    macro_row["top5_overlap_mean"] = (
        category_summary["top5_overlap_mean"].mean()
    )
    rows.append(macro_row)

    micro_row = {
        "scope": "MICRO",
        "query_count": len(results),
    }

    for metric in metric_columns:
        micro_row[f"e0_{metric}"] = results[f"e0_{metric}"].mean()
        micro_row[f"e1_{metric}"] = results[f"e1_{metric}"].mean()
        micro_row[f"delta_{metric}"] = (
            micro_row[f"e1_{metric}"] - micro_row[f"e0_{metric}"]
        )

    micro_row["top5_exact_agreement"] = (
        results["top5_exact_agreement"].mean()
    )
    micro_row["top5_overlap_mean"] = (
        results["top5_overlap"].mean()
    )
    rows.append(micro_row)

    return pd.DataFrame(rows)


def main():
    X_e0, X_e1, metadata = load_and_validate()

    categories = metadata["gt_category"].astype(str).to_numpy()
    alert_ids = metadata["alert_id"].astype(str).to_numpy()

    print("\n=== EVALUATE E0 ===")
    results_e0 = evaluate(X_e0, categories, alert_ids)

    print("E0 evaluated queries:", len(results_e0))

    print("\n=== EVALUATE E1 ===")
    results_e1 = evaluate(X_e1, categories, alert_ids)

    print("E1 evaluated queries:", len(results_e1))

    if not results_e0["alert_id"].equals(results_e1["alert_id"]):
        raise ValueError("E0/E1 query order differs.")

    print("\n=== COMPARE PER-QUERY RESULTS ===")

    results = results_e0[
        ["alert_id", "gt_category"]
    ].copy()

    for k in K_VALUES:
        results[f"e0_precision_at_{k}"] = (
            results_e0[f"precision_at_{k}"].to_numpy()
        )
        results[f"e1_precision_at_{k}"] = (
            results_e1[f"precision_at_{k}"].to_numpy()
        )
        results[f"delta_precision_at_{k}"] = (
            results[f"e1_precision_at_{k}"]
            - results[f"e0_precision_at_{k}"]
        )

    exact_agreement = []
    overlaps = []

    for ids_e0, ids_e1 in zip(
        results_e0["top5_ids"],
        results_e1["top5_ids"],
    ):
        exact_agreement.append(ids_e0 == ids_e1)
        overlaps.append(
            len(set(ids_e0).intersection(ids_e1)) / 5
        )

    results["top5_exact_agreement"] = exact_agreement
    results["top5_overlap"] = overlaps
    results["e0_top5_ids"] = results_e0["top5_ids"].map(
        lambda ids: json.dumps(ids)
    )
    results["e1_top5_ids"] = results_e1["top5_ids"].map(
        lambda ids: json.dumps(ids)
    )

    print("Exact Top-5 ranking agreement:",
          f"{np.mean(exact_agreement):.6f}")
    print("Mean Top-5 overlap:",
          f"{np.mean(overlaps):.6f}")

    summary = build_summary(results)

    print("\n=== PRECISION AND RANKING SUMMARY ===")
    print(summary.round(6).to_string(index=False))

    print("\n=== QUERY COUNT PER CATEGORY ===")
    print(
        results["gt_category"]
        .value_counts()
        .sort_index()
        .to_string()
    )

    OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)

    results.to_csv(OUTPUT_PATH, index=False)
    summary.to_csv(SUMMARY_PATH, index=False)

    print("\n=== SAVED OUTPUTS ===")
    print("Per-query:", OUTPUT_PATH)
    print("Summary:", SUMMARY_PATH)


if __name__ == "__main__":
    main()
