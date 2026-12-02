"""Feature-group ablation for historical alert similarity retrieval."""

import sys
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics.pairwise import cosine_similarity

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from app.similarity import load_historical_dataset


OUTPUT_PATH = PROJECT_ROOT / "reports" / "similarity_feature_ablation.csv"
K_VALUES = (1, 3, 5)
EXCLUDED_CATEGORY = "unmatched"


def get_feature_indices(feature_names, selected_names):
    positions = {name: index for index, name in enumerate(feature_names)}
    missing = [name for name in selected_names if name not in positions]

    if missing:
        raise ValueError(f"Features missing from matrix: {missing[:5]}")

    return np.array(
        [positions[name] for name in selected_names],
        dtype=int,
    )


def evaluate_configuration(X, categories, alert_ids, feature_indices):
    selected_X = X[:, feature_indices]
    similarity = cosine_similarity(selected_X, selected_X, dense_output=True)

    query_indices = np.flatnonzero(
        categories != EXCLUDED_CATEGORY
    )

    records = []

    for query_index in query_indices:
        scores = similarity[query_index].copy()
        scores[alert_ids == alert_ids[query_index]] = -np.inf

        ranked_indices = np.argsort(-scores, kind="stable")
        ranked_indices = ranked_indices[
            np.isfinite(scores[ranked_indices])
        ][:max(K_VALUES)]

        neighbor_categories = categories[ranked_indices]

        record = {
            "query_category": categories[query_index],
        }

        for k in K_VALUES:
            selected = neighbor_categories[:k]
            record[f"precision_at_{k}"] = (
                np.sum(selected == categories[query_index]) / k
            )

        records.append(record)

    results = pd.DataFrame(records)

    per_category = results.groupby("query_category")[
        [f"precision_at_{k}" for k in K_VALUES]
    ].mean()

    return {
        "per_category": per_category,
        "macro": per_category.mean(),
        "micro": results[
            [f"precision_at_{k}" for k in K_VALUES]
        ].mean(),
    }


def main():
    X, metadata = load_historical_dataset()
    artifacts = joblib.load(
        PROJECT_ROOT / "data" / "preprocessing_artifacts.joblib"
    )

    feature_names = artifacts["feature_names"]
    groups = artifacts["feature_groups"]

    if X.shape[1] != len(feature_names):
        raise ValueError("Feature matrix and feature_names dimensions differ.")

    tfidf = get_feature_indices(feature_names, groups["tfidf"])
    categorical = get_feature_indices(feature_names, groups["categorical"])
    mitre = get_feature_indices(feature_names, groups["mitre"])
    numeric = get_feature_indices(feature_names, groups["numeric"])

    all_indices = np.arange(X.shape[1])

    rule_id_names = [
        name for name in groups["categorical"]
        if name.startswith("rule_id_")
    ]
    rule_id = get_feature_indices(feature_names, rule_id_names)

    configurations = {
        "baseline": all_indices,
        "tfidf_only": tfidf,
        "structured_only": np.concatenate(
            [categorical, mitre, numeric]
        ),
        "without_categorical": np.setdiff1d(
            all_indices, categorical
        ),
        "without_tfidf": np.setdiff1d(
            all_indices, tfidf
        ),
        "without_rule_id": np.setdiff1d(
            all_indices, rule_id
        ),
    }

    categories = metadata["gt_category"].astype(str).to_numpy()
    alert_ids = metadata["alert_id"].astype(str).to_numpy()

    all_results = []

    print("Feature matrix:", X.shape)
    print("Evaluation queries:", int(
        np.sum(categories != EXCLUDED_CATEGORY)
    ))
    print("\n=== FEATURE ABLATION RESULTS ===")

    for name, indices in configurations.items():
        if len(indices) == 0:
            raise ValueError(f"Configuration {name} has no features.")

        evaluation = evaluate_configuration(
            X,
            categories,
            alert_ids,
            indices,
        )

        print(f"\n--- {name} ({len(indices)} features) ---")
        print(evaluation["per_category"].round(4).to_string())
        print("Macro:")
        print(evaluation["macro"].round(4).to_string())
        print("Micro:")
        print(evaluation["micro"].round(4).to_string())

        for category, row in evaluation["per_category"].iterrows():
            for k in K_VALUES:
                all_results.append({
                    "configuration": name,
                    "feature_count": len(indices),
                    "category": category,
                    "metric": f"precision_at_{k}",
                    "value": float(row[f"precision_at_{k}"]),
                })

        for k in K_VALUES:
            all_results.append({
                "configuration": name,
                "feature_count": len(indices),
                "category": "MACRO",
                "metric": f"precision_at_{k}",
                "value": float(evaluation["macro"][f"precision_at_{k}"]),
            })
            all_results.append({
                "configuration": name,
                "feature_count": len(indices),
                "category": "MICRO",
                "metric": f"precision_at_{k}",
                "value": float(evaluation["micro"][f"precision_at_{k}"]),
            })

    output = pd.DataFrame(all_results)
    OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    output.to_csv(OUTPUT_PATH, index=False)

    print(f"\nDetailed results saved to: {OUTPUT_PATH}")


if __name__ == "__main__":
    main()
