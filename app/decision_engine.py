
"""Evidence-based triage decisions for supported Wazuh rules."""

from __future__ import annotations

from typing import Any


RULE_DECISIONS: dict[str, dict[str, Any]] = {
    "31101": {
        "verdict": "Needs Review",
        "reason_code": "WEB_REQUEST_REQUIRES_CONTEXT",
        "decision_reason": (
            "A web request was detected, but the request alone does not "
            "establish malicious activity or verified benign intent."
        ),
        "limitations": [
            "The alert does not independently establish the intent of the request.",
            "HTTP status and URL context must be interpreted with application and authorization context.",
        ],
    },
    "31151": {
        "verdict": "Notify",
        "reason_code": "WEB_ERROR_BURST_DETECTED",
        "decision_reason": (
            "Wazuh detected multiple HTTP 400 responses from the same source "
            "within its configured correlation window. This warrants investigation."
        ),
        "limitations": [
            "The rule does not establish successful exploitation.",
            "The alert-only dataset may not contain every event used by Wazuh correlation.",
            "previous_output is contextual data and is not independently treated as threshold proof.",
        ],
    },
    "31516": {
        "verdict": "Notify",
        "reason_code": "SENSITIVE_URL_ACCESS_DETECTED",
        "decision_reason": (
            "Wazuh detected a request matching a configured sensitive URL pattern. "
            "The attempted access warrants investigation."
        ),
        "limitations": [
            "A matching URL does not establish successful access or exploitation.",
            "HTTP response status must be interpreted separately.",
        ],
    },
    "60109": {
        "verdict": "Needs Review",
        "reason_code": "ACCOUNT_CREATION_REQUIRES_AUTHORIZATION",
        "decision_reason": (
            "A Windows account creation or enablement event was detected, "
            "but authorization context is unavailable."
        ),
        "limitations": [
            "The alert does not establish whether the account change was authorized.",
        ],
    },
    "60110": {
        "verdict": "Needs Review",
        "reason_code": "ACCOUNT_MODIFICATION_REQUIRES_AUTHORIZATION",
        "decision_reason": (
            "A Windows account modification event was detected, "
            "but authorization context is unavailable."
        ),
        "limitations": [
            "The alert does not establish whether the account modification was authorized.",
        ],
    },
    "60111": {
        "verdict": "Needs Review",
        "reason_code": "ACCOUNT_DELETION_REQUIRES_AUTHORIZATION",
        "decision_reason": (
            "A Windows account disablement or deletion event was detected, "
            "but authorization context is unavailable."
        ),
        "limitations": [
            "The alert does not establish whether the account change was authorized.",
        ],
    },
    "60122": {
        "verdict": "Needs Review",
        "reason_code": "INDIVIDUAL_LOGON_FAILURE",
        "decision_reason": (
            "A Windows logon failure was detected. A single failed logon "
            "does not establish brute-force activity or malicious intent."
        ),
        "limitations": [
            "This rule represents an individual logon failure, not a brute-force threshold.",
            "Source and target context are insufficient to establish malicious intent.",
            "The rule MITRE mapping is not treated as independent behavioral evidence.",
        ],
    },
    "60160": {
        "verdict": "Needs Review",
        "reason_code": "DOMAIN_GROUP_CHANGE_REQUIRES_AUTHORIZATION",
        "decision_reason": (
            "A member was added to or removed from the Domain Users group, "
            "but authorization context is unavailable."
        ),
        "limitations": [
            "The alert does not establish whether the group membership change was authorized.",
            "The actor account name alone does not establish authorization.",
        ],
    },
    "60170": {
        "verdict": "Needs Review",
        "reason_code": "LOCAL_GROUP_CHANGE_REQUIRES_AUTHORIZATION",
        "decision_reason": (
            "A member was added to or removed from the local Users group, "
            "but authorization context is unavailable."
        ),
        "limitations": [
            "The alert does not establish whether the group membership change was authorized.",
            "The actor account name alone does not establish authorization.",
        ],
    },
    "60204": {
        "verdict": "Notify",
        "reason_code": "AUTH_FAILURE_AGGREGATION",
        "decision_reason": (
            "Wazuh detected an aggregation of Windows authentication failures. "
            "The pattern warrants investigation."
        ),
        "limitations": [
            "The alert does not establish successful account compromise.",
            "The frequency field describes rule configuration and is not an independent count of observed events.",
            "previous_output is contextual data and is not independently treated as complete threshold proof.",
        ],
    },
    "60602": {
        "verdict": "Needs Review",
        "reason_code": "APPLICATION_ERROR_REQUIRES_CONTEXT",
        "decision_reason": (
            "A Windows Application channel error event was detected. "
            "Application impact and operational context are unavailable."
        ),
        "limitations": [
            "Application severity ERROR is not equivalent to security threat severity.",
            "The alert does not establish whether the error is benign, expected, or security-related.",
        ],
    },
}


# Placeholder handling is deliberately field-specific.
PLACEHOLDER_VALUES: dict[str, set[str]] = {
    "data.win.eventdata.targetUserName": {"none"},
}


def _get_nested(mapping: Any, *keys: str) -> Any:
    """Safely retrieve a nested dictionary value."""
    current = mapping

    for key in keys:
        if not isinstance(current, dict):
            return None
        current = current.get(key)

    return current


def _classify_evidence(field: str, value: Any) -> str:
    """Classify evidence availability without modifying its raw value."""
    if value is None:
        return "unavailable"

    if isinstance(value, str):
        if not value.strip():
            return "unavailable"

        normalized_value = value.strip().casefold()

        if normalized_value in PLACEHOLDER_VALUES.get(field, set()):
            return "placeholder"

    return "available"


def _add_evidence(
    evidence: list[dict[str, Any]],
    field: str,
    value: Any,
    description: str,
) -> None:
    """Append evidence with an explicit quality classification."""
    quality = _classify_evidence(field, value)

    if quality == "unavailable":
        return

    item = {
        "field": field,
        "value": value,
        "quality": quality,
        "description": description,
    }

    if quality == "placeholder":
        item["interpretation"] = (
            "The source contains a placeholder value and does not "
            "provide meaningful information for this field."
        )

    evidence.append(item)


def _collect_evidence(
    normalized_alert: dict[str, Any],
    rule_id: str,
) -> list[dict[str, Any]]:
    evidence: list[dict[str, Any]] = []

    rule = normalized_alert.get("rule", {})
    data = normalized_alert.get("data")

    if not isinstance(data, dict):
        data = {}

    win_system = _get_nested(data, "win", "system")
    win_eventdata = _get_nested(data, "win", "eventdata")

    if not isinstance(win_system, dict):
        win_system = {}

    if not isinstance(win_eventdata, dict):
        win_eventdata = {}

    if rule_id in {"31101", "31151", "31516"}:
        web_fields = (
            ("action", "data.action", "HTTP action or method."),
            ("srcip", "data.srcip", "Source IP address."),
            ("id", "data.id", "HTTP response status or related web event field."),
            ("url", "data.url", "Requested URL."),
            ("user_agent", "data.user_agent", "HTTP User-Agent value."),
        )

        for key, field, description in web_fields:
            _add_evidence(
                evidence,
                field,
                data.get(key),
                description,
            )

        if rule_id == "31151":
            _add_evidence(
                evidence,
                "previous_output",
                normalized_alert.get("previous_output"),
                "Previous output supplied by the Wazuh alert; contextual only.",
            )

    elif rule_id in {"60109", "60110", "60111"}:
        fields = (
            ("eventID", "data.win.system.eventID", "Windows event ID."),
            ("severityValue", "data.win.system.severityValue", "Windows audit severity."),
            ("targetUserName", "data.win.eventdata.targetUserName", "Target account name."),
            ("targetSid", "data.win.eventdata.targetSid", "Target account SID."),
            ("subjectUserName", "data.win.eventdata.subjectUserName", "Actor account name."),
            ("subjectUserSid", "data.win.eventdata.subjectUserSid", "Actor account SID."),
            ("subjectLogonId", "data.win.eventdata.subjectLogonId", "Actor logon session ID."),
        )

        for key, field, description in fields:
            value = (
                win_system.get(key)
                if key in {"eventID", "severityValue"}
                else win_eventdata.get(key)
            )

            _add_evidence(evidence, field, value, description)

    elif rule_id == "60122":
        fields = (
            ("eventID", win_system.get("eventID"), "Windows event ID."),
            ("severityValue", win_system.get("severityValue"), "Windows audit severity."),
            ("targetUserName", win_eventdata.get("targetUserName"), "Account that failed to log on."),
            ("ipAddress", win_eventdata.get("ipAddress"), "Source IP address."),
            ("logonType", win_eventdata.get("logonType"), "Windows logon type."),
            ("authenticationPackageName", win_eventdata.get("authenticationPackageName"), "Authentication package."),
            ("status", win_eventdata.get("status"), "Authentication status code."),
            ("subStatus", win_eventdata.get("subStatus"), "Authentication sub-status code."),
            ("workstationName", win_eventdata.get("workstationName"), "Source workstation name."),
        )

        for key, value, description in fields:
            field = (
                f"data.win.system.{key}"
                if key in {"eventID", "severityValue"}
                else f"data.win.eventdata.{key}"
            )

            _add_evidence(evidence, field, value, description)

    elif rule_id in {"60160", "60170"}:
        fields = (
            ("eventID", win_system.get("eventID"), "Windows event ID."),
            ("severityValue", win_system.get("severityValue"), "Windows audit severity."),
            ("memberSid", win_eventdata.get("memberSid"), "Member SID affected by the group change."),
            ("targetUserName", win_eventdata.get("targetUserName"), "Target group name."),
            ("targetSid", win_eventdata.get("targetSid"), "Target group SID."),
            ("subjectUserName", win_eventdata.get("subjectUserName"), "Actor account name."),
            ("subjectUserSid", win_eventdata.get("subjectUserSid"), "Actor account SID."),
            ("subjectLogonId", win_eventdata.get("subjectLogonId"), "Actor logon session ID."),
        )

        for key, value, description in fields:
            field = (
                f"data.win.system.{key}"
                if key in {"eventID", "severityValue"}
                else f"data.win.eventdata.{key}"
            )

            _add_evidence(evidence, field, value, description)

    elif rule_id == "60204":
        fields = (
            ("eventID", win_system.get("eventID"), "Windows event ID."),
            ("severityValue", win_system.get("severityValue"), "Windows audit severity."),
            ("targetUserName", win_eventdata.get("targetUserName"), "Account associated with the failed logon."),
            ("ipAddress", win_eventdata.get("ipAddress"), "Source IP address."),
            ("logonType", win_eventdata.get("logonType"), "Windows logon type."),
            ("frequency", rule.get("frequency"), "Configured Wazuh rule frequency; not an observed event count."),
            ("previous_output", normalized_alert.get("previous_output"), "Previous output supplied by Wazuh; contextual only."),
        )

        for key, value, description in fields:
            if key == "frequency":
                field = "rule.frequency"
            elif key == "previous_output":
                field = "previous_output"
            elif key in {"eventID", "severityValue"}:
                field = f"data.win.system.{key}"
            else:
                field = f"data.win.eventdata.{key}"

            _add_evidence(evidence, field, value, description)

    elif rule_id == "60602":
        fields = (
            ("providerName", win_system.get("providerName"), "Windows event provider."),
            ("eventID", win_system.get("eventID"), "Windows event ID."),
            ("channel", win_system.get("channel"), "Windows event channel."),
            ("severityValue", win_system.get("severityValue"), "Application event severity."),
            ("message", win_system.get("message"), "Windows event message."),
            ("data", win_eventdata.get("data"), "Application event data."),
        )

        for key, value, description in fields:
            field = (
                "data.win.eventdata.data"
                if key == "data"
                else f"data.win.system.{key}"
            )

            _add_evidence(evidence, field, value, description)

    return evidence


def evaluate_alert(normalized_alert: dict[str, Any]) -> dict[str, Any]:
    """Evaluate one normalized alert belonging to the configured rule scope."""

    if not isinstance(normalized_alert, dict):
        raise TypeError("normalized_alert must be a dictionary")

    rule = normalized_alert.get("rule")

    if not isinstance(rule, dict):
        raise ValueError("normalized_alert.rule must be a dictionary")

    rule_id = rule.get("id")

    if not isinstance(rule_id, str) or not rule_id.strip():
        raise ValueError("normalized_alert.rule.id must be a non-empty string")

    rule_id = rule_id.strip()

    decision = RULE_DECISIONS.get(rule_id)

    if decision is None:
        raise ValueError(f"Rule {rule_id} has no configured decision")

    evidence = _collect_evidence(normalized_alert, rule_id)

    detection_metadata = {
        "rule_id": rule_id,
        "rule_description": rule.get("description"),
    }

    return {
        "processing_status": "analyzed",
        "verdict": decision["verdict"],
        "reason_code": decision["reason_code"],
        "decision_reason": decision["decision_reason"],
        "detection_metadata": detection_metadata,
        "evidence": evidence,
        "limitations": list(decision["limitations"]),
        "requires_analyst_review": True,
    }

