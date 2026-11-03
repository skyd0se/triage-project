
"""Orchestration layer for Wazuh alert processing."""

from typing import Any

from app.decision_engine import evaluate_alert
from app.normalization import normalize_alert, validate_input
from app.scope import detect_scope


def analyze_alert(alert: Any) -> dict[str, Any]:
    """Validate, normalize, scope-check, and evaluate one Wazuh alert."""

    errors = validate_input(alert)

    if errors:
        return {
            "processing_status": "invalid_input",
            "alert_id": alert.get("id") if isinstance(alert, dict) else None,
            "errors": errors,
        }

    normalized = normalize_alert(alert)
    scope = detect_scope(normalized)

    if scope["scope_status"] == "unsupported":
        return {
            "processing_status": "unsupported",
            "alert_id": normalized["alert_id"],
            "scope": scope,
            "normalized": normalized,
        }

    decision = evaluate_alert(normalized)

    return {
        "processing_status": decision["processing_status"],
        "alert_id": normalized["alert_id"],
        "scope": scope,
        "normalized": normalized,
        "detection_metadata": decision["detection_metadata"],
        "verdict": decision["verdict"],
        "reason_code": decision["reason_code"],
        "decision_reason": decision["decision_reason"],
        "evidence": decision["evidence"],
        "limitations": decision["limitations"],
        "requires_analyst_review": decision["requires_analyst_review"],
    }


def analyze_batch(alerts: list[Any]) -> list[dict[str, Any]]:
    """Process multiple alerts independently."""

    if not isinstance(alerts, list):
        raise TypeError("alerts must be a list")

    return [analyze_alert(alert) for alert in alerts]

