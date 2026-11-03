"""Validation and normalization for Wazuh alert JSON objects.

This module deliberately does not assign triage verdicts. It only validates
the minimum input contract and converts heterogeneous Wazuh records into a
stable internal envelope while preserving the original payload.
"""

from __future__ import annotations

from copy import deepcopy
from datetime import datetime
from typing import Any


class AlertValidationError(ValueError):
    """Raised when a Wazuh alert does not satisfy the minimum input contract."""

    def __init__(self, errors: list[str]) -> None:
        self.errors = errors
        super().__init__("Invalid Wazuh alert: " + "; ".join(errors))


def _is_nonempty_string(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _is_integer(value: Any) -> bool:
    # bool is a subclass of int in Python, but is not a valid rule level/count.
    return isinstance(value, int) and not isinstance(value, bool)


def _valid_timestamp(value: Any) -> bool:
    if not _is_nonempty_string(value):
        return False

    candidate = value.strip()
    if candidate.endswith("Z"):
        candidate = candidate[:-1] + "+00:00"

    try:
        # Handles Wazuh timestamps such as 2026-10-10T02:05:44.045+0000.
        datetime.fromisoformat(candidate)
        return True
    except ValueError:
        return False


def validate_input(alert: Any) -> list[str]:
    """Return validation errors; an empty list means the input is valid.

    Required fields are based on the observed 7,070-record JSONL sample:
    root id/timestamp, rule id/level/description/firedtimes, agent object,
    and decoder.name. Optional or heterogeneous payload fields are not
    required.
    """
    errors: list[str] = []

    if not isinstance(alert, dict):
        return ["alert must be a JSON object"]

    if not _is_nonempty_string(alert.get("id")):
        errors.append("id must be a non-empty string")

    if not _valid_timestamp(alert.get("timestamp")):
        errors.append("timestamp must be a valid ISO-8601 timestamp string")

    rule = alert.get("rule")
    if not isinstance(rule, dict):
        errors.append("rule must be an object")
    else:
        if not _is_nonempty_string(rule.get("id")):
            errors.append("rule.id must be a non-empty string")

        if not _is_integer(rule.get("level")):
            errors.append("rule.level must be an integer")

        if not _is_nonempty_string(rule.get("description")):
            errors.append("rule.description must be a non-empty string")

        if not _is_integer(rule.get("firedtimes")):
            errors.append("rule.firedtimes must be an integer")

        if "frequency" in rule and rule["frequency"] is not None:
            if not _is_integer(rule["frequency"]):
                errors.append("rule.frequency must be an integer when present")

        if "mitre" in rule and rule["mitre"] is not None:
            if not isinstance(rule["mitre"], dict):
                errors.append("rule.mitre must be an object when present")

    agent = alert.get("agent")
    if not isinstance(agent, dict):
        errors.append("agent must be an object")

    decoder = alert.get("decoder")
    if not isinstance(decoder, dict):
        errors.append("decoder must be an object")
    elif not _is_nonempty_string(decoder.get("name")):
        errors.append("decoder.name must be a non-empty string")

    if "data" in alert and alert["data"] is not None:
        if not isinstance(alert["data"], dict):
            errors.append("data must be an object when present")

    for field in ("full_log", "previous_output", "location"):
        if field in alert and alert[field] is not None:
            if not isinstance(alert[field], str):
                errors.append(f"{field} must be a string when present")

    return errors


def _optional_string(mapping: dict[str, Any], key: str) -> str | None:
    value = mapping.get(key)
    if value is None:
        return None
    if isinstance(value, (str, int)) and not isinstance(value, bool):
        return str(value)
    return None


def normalize_alert(alert: dict[str, Any]) -> dict[str, Any]:
    """Validate and normalize one Wazuh alert without assigning a verdict.

    The original Wazuh object is retained under ``raw_payload``. Nested
    decoder-specific data is copied without flattening or modifying it.
    """
    errors = validate_input(alert)
    if errors:
        raise AlertValidationError(errors)

    rule = alert["rule"]
    agent = alert["agent"]
    decoder = alert["decoder"]

    mitre = rule.get("mitre")
    if mitre is not None:
        mitre = deepcopy(mitre)

    frequency = rule.get("frequency")

    return {
        "schema_version": "1.0",
        "alert_id": alert["id"],
        "timestamp": alert["timestamp"],
        "rule": {
            "id": str(rule["id"]),
            "level": rule["level"],
            "description": rule["description"],
            "firedtimes": rule["firedtimes"],
            "frequency": frequency,
            "mitre": mitre,
        },
        "agent": {
            "id": _optional_string(agent, "id"),
            "name": _optional_string(agent, "name"),
            "ip": _optional_string(agent, "ip"),
        },
        "decoder": {
            "name": decoder["name"],
        },
        "data": deepcopy(alert.get("data")),
        "full_log": alert.get("full_log"),
        "previous_output": alert.get("previous_output"),
        "location": alert.get("location"),
        "raw_payload": deepcopy(alert),
    }


def analyze_batch_input(alerts: list[Any]) -> list[dict[str, Any]]:
    """Normalize a batch and return one result per input record.

    This helper intentionally reports per-record validation failures rather
    than aborting the entire batch. It is an ingestion helper, not a triage
    decision engine.
    """
    if not isinstance(alerts, list):
        raise TypeError("alerts must be a list")

    results: list[dict[str, Any]] = []

    for index, alert in enumerate(alerts):
        errors = validate_input(alert)
        if errors:
            results.append({
                "index": index,
                "status": "invalid_input",
                "errors": errors,
            })
            continue

        results.append({
            "index": index,
            "status": "valid",
            "normalized": normalize_alert(alert),
        })

    return results
