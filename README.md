# Alert-Triage Decision-Support Tool

A local, explainable alert triage decision support tool developed as a personal proof of concept to explore evidence-based evaluation of Wazuh log alerts for Level 1 SOC workflows.

## Overview

Security alert triage requires analysts to assess whether an alert warrants notification, can be classified as a false positive, or requires further investigation (Needs Review).

This project implements an evidence gated, rule based decision engine for a configured subset of Wazuh alerts, and ONLY those subsets. It evaluates detection context and available event evidence to produce an explainable triage result rather than relying on alert rule IDs alone.

The tool supports three verdict categories:

- **Notify** — Available evidence that usually requires notification. This does not establish that an attack was successful, but it is likely malicious and important enough to be notified.
- **FP (False Positive)** — Available evidence supports classifying the alert as non-actionable and/or not malicious within the evaluated context.
- **Needs Review** — Evidence is insufficient, incomplete, or contradictory and requires further investigation/escalation.

Alerts outside the configured evaluation scope are classified as unsupported and do not receive a triage verdict. This is an independent project meant for personal study, enrichment, and local MVP. It is not an internal company system, a production SOC platform, or a deliverable intended for organizational deployment.

## Decision Architecture

The alert-processing workflow consists of:

1. Input validation
2. Alert normalization
3. Rule-decoder scope detection
4. Rule-based decision evaluation
5. Historical similarity retrieval
6. Triage result presentation

The application uses `analyze_alert()` as the orchestration entry point. The analyzer validates and normalizes an input alert, checks its rule decoder scope, and invokes the decision engine only when the alert is supported. Detection metadata is kept separate from event evidence. Missing, empty, or placeholder values are not treated as verified evidence. The `requires_analyst_review` flag is presented separately from the triage verdict. A `Notify` verdict does not necessarily mean that no further analyst review is required.

### Decision and Context Separation

The decision engine evaluates alerts independently using configured rule-specific logic. Historical similarity retrieval is a separate contextual component. It retrieves similar historical alerts based on feature representations and cosine similarity. Historical metadata, including ground-truth categories and labels, is displayed only as reference information. Similarity results must not independently determine or modify:

- Triage verdicts
- Decision reason codes
- Analyst-review requirements

Clustering experiments are also separate research activities. Their results are exploratory and are not integrated into the application's decision workflow.

## Historical Similarity

The application includes a historical similarity retrieval component.

The retrieval process:

1. Converts a normalized alert into the historical feature schema.
2. Applies previously fitted preprocessing artifacts.
3. Computes cosine similarity against the historical feature matrix.
4. Excludes an exact self-match when the query contains an `alert_id`.
5. Returns up to five historical neighbors by default.

Displayed historical information includes similarity score, alert ID, timestamp, rule information, source IP, historical category, and historical label. Historical labels are references only. A high similarity score does not establish that two alerts have the same security meaning or triage outcome, but it shall provide a nice context about the alert itself.

The feature representation and similarity experiments were evaluated using a lab-generated dataset. Their results should not be interpreted as evidence of general performance in production SOC environments.

## User Interface

The application provides a local Streamlit interface for processing one Wazuh alert JSON object at a time, where the user can paste an alert JSON object into the input area and request analysis.

The interface handles three processing outcomes:

- **Analyzed** — Displays the triage verdict, analyst-review requirement, reason code, decision explanation, detection metadata, evidence, limitations, and similar historical alerts when available.
- **Unsupported** — Displays scope information and explains why no triage verdict was generated.
- **Invalid Input** — Displays JSON parsing or input-validation errors without generating a triage verdict.

The interface is intended for local proof-of-concept use and does not provide batch processing or persistent alert history.

## Project Scope

The current implementation focuses on a configured subset of Wazuh rule-decoder pairs:

| Wazuh rule IDs | Supported decoder |
|---|---|
| 31101, 31151, 31516 | `web-accesslog-iis-default` |
| 60109, 60110, 60111, 60122, 60160, 60170, 60204, 60602 | `windows_eventchannel` |

Unknown rules and supported rules paired with an unexpected decoder are classified as unsupported.

The tool does not replace analyst judgment, establish that an attack was successful, or provide a production-ready SOC monitoring platform.

## Technology

- Python
- Streamlit — local user interface
- pandas
- NumPy
- SciPy
- scikit-learn
- SQLite — considered for future persistence, but not currently implemented

Research and dataset-processing dependencies are maintained separately from application dependencies:

- `requirements-app.txt`
- `requirements-research.txt`

## Reproducing Similarity Experiments

The similarity experiments can be reproduced from the lab-generated dataset included in `data/labeled_dataset_clean.csv`.

The research environment is kept separate from the application environment to avoid dependency-version conflicts.

### 1. Create the research environment

From the project root:

```bash
python3 -m venv .venv-research
.venv-research/bin/python3 -m pip install -r requirements-research.txt
```

### 2. Generate the E0 baseline features

Run the baseline feature engineering script from the `lab/generator/` directory because its input and output paths are relative to the working directory:

```bash
cd lab/generator
../../.venv-research/bin/python3 feature_engineering.py
cd ../..
```

This generates the baseline feature matrix, metadata, feature names, and fitted preprocessing artifacts under `data/`.

### 3. Evaluate E0 similarity

From the project root:

```bash
.venv-research/bin/python3 scripts/evaluate_similarity.py
```

The per-query evaluation results are saved to `reports/similarity_evaluation.csv`.

### 4. Generate E1 User-Agent features

From the project root:

```bash
.venv-research/bin/python3 lab/generator/feature_engineering_ua.py
```

This generates the E1 feature matrix, metadata, and preprocessing artifacts under `data/`.

### 5. Compare E0 and E1

From the project root:

```bash
.venv-research/bin/python3 scripts/evaluate_similarity_e0_vs_e1.py
```

The per-query comparison and summary results are saved under `reports/`.

### 6. Run feature ablation

From the project root:

```bash
.venv-research/bin/python3 scripts/evaluate_feature_ablation.py
```

The ablation results are saved to `reports/similarity_feature_ablation.csv`.

The generated feature matrices and preprocessing artifacts are intermediate research assets. The experiments start from the included labeled dataset; they do not reproduce the original raw-alert generation process.

## Running the Application

From the project root, activate the application environment and run Streamlit:

```bash
.venv/bin/python -m streamlit run streamlit_app.py
```

Cloud deployment, external API services, multi-user operation, and production integration are outside the current project scope.

## Testing and Validation

The project includes automated tests for application logic and supporting components. The latest recorded automated test result is:

- **124 tests passed**
- **132 subtests passed**

Manual Streamlit end-to-end testing covered six representative scenarios:

| Scenario | Expected result | Status |
|---|---|---|
| Rule 31101, HTTP 404, `/favicon.ico` | FP | Passed |
| Rule 31101, `/admin/favicon.ico` | Needs Review | Passed |
| Rule 31101, HTTP 404, `/admin/login` | Needs Review | Passed |
| Rule 60204 | Notify | Passed |
| Unknown rule 99999 | Unsupported, no verdict | Passed |
| Rule 31101 with `windows_eventchannel` decoder | Unsupported, no verdict | Passed |

Additional runtime checks confirmed:

- Application dependencies can be installed in a clean virtual environment.
- The Streamlit application starts without application exceptions under `AppTest`.
- Historical similarity assets can be loaded.
- Similarity retrieval returns historical neighbors, excludes the query alert ID, and produces valid cosine similarity scores in the tested scenario.

These results demonstrate the tested scenarios only. They do not establish exhaustive correctness, production compatibility, or operational readiness.

## Limitations

- Decision coverage is limited to configured Wazuh rules and supported decoders.
- Verdicts depend on the quality and completeness of available event evidence.
- Missing authorization, operational, or contextual information can require analyst review.
- Wazuh production compatibility has not been established through integration with a production SOC environment.
- Historical similarity results are contextual references and may include alerts with different historical labels.
- Clustering results are exploratory and are not used to determine triage verdicts.
- The research dataset is lab-generated and does not establish production performance or generalization to real-world SOC environments.
- SQLite persistence, batch processing, authentication, multi-user operation, and production deployment are not implemented.

## CHANGELOG

Implemented:

- Input validation
- Alert normalization
- Rule-decoder scope detection
- Evidence-gated rule-based decision engine
- Analyzer orchestration
- Historical similarity retrieval
- Historical similarity presentation in the Streamlit interface
- Runtime feature adaptation using fitted preprocessing artifacts
- Automated tests for application and supporting logic
- Local Streamlit interface
- Manual end-to-end UI testing for representative analyzed and unsupported scenarios

Research completed:

- Lab-generated alert dataset
- Feature engineering
- Initial similarity experiments
- Initial clustering experiments

Not implemented:

- SQLite persistence
- Batch alert processing
- Clustering integration into the application
- Production Wazuh/SOC integration
- Cloud deployment and multi-user operation
