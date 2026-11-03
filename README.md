# Alert-Triage Decision-Support Tool

A lightweight, explainable alert-triage decision-support tool designed to assist Level 1 Security Operations Center (SOC) analysts in evaluating Wazuh security alerts.

## Overview

Security alert triage requires analysts to assess whether an alert warrants escalation, can be classified as a false positive, or requires further investigation.

This project implements a rule-based decision engine that evaluates configured Wazuh alerts using documented detection context and available event evidence. The system produces an explainable triage result rather than relying on the alert rule ID alone.

The tool supports three verdict categories:

- **Notify** — The available evidence warrants notification or escalation. This does not establish that an attack was successful.
- **False Positive (FP)** — The alert is determined to be non-actionable based on verified benign context. Automatic FP classification is only appropriate when sufficient evidence supports it.
- **Needs Review** — The available evidence is insufficient, incomplete, or conflicting and requires further analyst investigation.

Alerts outside the configured decision-engine scope are identified as unsupported and are not assigned a triage verdict.

## Decision Architecture

The processing workflow consists of:

1. Input validation
2. Alert normalization
3. Scope detection
4. Rule-based decision evaluation
5. Evidence collection and explanation
6. Triage result generation

The decision engine separates detection metadata from event evidence. Missing or placeholder values are not treated as verified evidence.

Historical similarity and clustering are exploratory/contextual components. They do not independently determine triage verdicts.

## Project Scope

This project is a local proof of concept intended to demonstrate explainable alert-triage decision support.

It does not replace analyst judgment, establish that an attack was successful, or provide a production-ready SOC monitoring platform.

The current implementation focuses on a configured subset of Wazuh rules. Valid alerts outside that scope can be recognized but do not receive an automated verdict.

## Technology

- Python
- pandas
- NumPy
- SciPy
- scikit-learn
- SQLite (planned persistence component)
- Streamlit (planned user interface)

Research and dataset-processing dependencies are listed in `requirements-research.txt`.

## Limitations

- Decision coverage is limited to configured Wazuh rules and supported decoders.
- Verdicts depend on the quality and completeness of available event evidence.
- Missing authorization and operational context can require analyst review.
- Clustering results are exploratory and are not used as verdict labels.
- The current research dataset is lab-generated and does not establish production performance or generalization to real-world SOC environments.

## Project Status

The rule-based decision engine, input normalization, scope detection, and unit tests are implemented.

SQLite persistence and the Streamlit interface remain planned components.
