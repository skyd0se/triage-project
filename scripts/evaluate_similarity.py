"""Offline leave-one-out evaluation for historical alert similarity."""

import sys
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics.pairwise import cosine_similarity

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from app.similarity import load_historical_dataset


OUTPUT_PATH = PROJECT_ROOT / "reports" / "similarity_evaluation.csv"
K_VALUES = (1, 3, 5)
EXCLUDED_CATEGORY = "unmatched"


def main() -> None:
    X, metadata = load_historical_dataset()

    categories = metadata["gt_category"].astype(str).to_numpy()
    alert_ids = metadata["alert_id"].astype(str).to_numpy()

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

        self_match = alert_ids == query_id
        scores[self_match] = -np.inf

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

        record = {
            "alert_id": query_id,
            "gt_category": query_category,
        }

        for k in K_VALUES:
            selected = neighbor_categories[:k]
            relevant = int(np.sum(selected == query_category))
            record[f"precision_at_{k}"] = relevant / k

        records.append(record)

    results = pd.DataFrame(records)

    print("=== QUERY SUMMARY ===")
    print("Total dataset alerts:", len(metadata))
    print(
        "Excluded unmatched queries:",
        int((categories == EXCLUDED_CATEGORY).sum()),
    )
    print("Evaluated queries:", len(results))

    print("\n=== QUERY COUNT PER CATEGORY ===")
    print(results["gt_category"].value_counts().sort_index().to_string())

    print("\n=== PRECISION@K PER CATEGORY ===")
    per_category = results.groupby("gt_category")[
        [f"precision_at_{k}" for k in K_VALUES]
    ].mean()
    print(per_category.round(6).to_string())

    print("\n=== MACRO AVERAGE ===")
    print(per_category.mean().round(6).to_string())

    print("\n=== MICRO AVERAGE ===")
    print(
        results[
            [f"precision_at_{k}" for k in K_VALUES]
        ].mean().round(6).to_string()
    )

    OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    results.to_csv(OUTPUT_PATH, index=False)

    print(f"\nPer-query results saved to: {OUTPUT_PATH}")


if __name__ == "__main__":
    main()
