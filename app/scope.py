"""Rule-scope detection for normalized Wazuh alerts.

This module determines whether a rule ID and decoder combination is
configured for the current MVP decision-engine implementation.

Scope detection establishes rule support only. It does not establish
individual alert ground-truth availability, evaluation coverage,
maliciousness, or a triage verdict.
"""

from __future__ import annotations

from typing import Any


SUPPORTED_RULE_DECODERS: dict[str, str] = {
    "31101": "web-accesslog-iis-default",
    "31151": "web-accesslog-iis-default",
    "31516": "web-accesslog-iis-default",
    "60109": "windows_eventchannel",
    "60110": "windows_eventchannel",
    "60111": "windows_eventchannel",
    "60122": "windows_eventchannel",
    "60160": "windows_eventchannel",
    "60170": "windows_eventchannel",
    "60204": "windows_eventchannel",
    "60602": "windows_eventchannel",
}


def detect_scope(normalized_alert: dict[str, Any]) -> dict[str, Any]:
    """Determine whether a normalized alert belongs to the configured scope.

    A rule is supported only when both its rule ID and decoder match the
    configured rule-decoder mapping.

    Important:
    - Supported means the rule-decoder combination is implemented.
    - Supported does not mean this individual alert has ground truth.
    - Supported does not mean the alert is malicious or benign.
    - No triage verdict is produced.
    """

    if not isinstance(normalized_alert, dict):
        raise TypeError("normalized_alert must be a dictionary")

    rule = normalized_alert.get("rule")
    decoder = normalized_alert.get("decoder")

    if not isinstance(rule, dict) or not isinstance(decoder, dict):
        raise ValueError(
            "normalized_alert must contain rule and decoder dictionaries"
        )

    rule_id = rule.get("id")
    decoder_name = decoder.get("name")

    if not isinstance(rule_id, str) or not rule_id.strip():
        raise ValueError(
            "normalized_alert.rule.id must be a non-empty string"
        )

    if not isinstance(decoder_name, str) or not decoder_name.strip():
        raise ValueError(
            "normalized_alert.decoder.name must be a non-empty string"
        )

    rule_id = rule_id.strip()
    decoder_name = decoder_name.strip()

    expected_decoder = SUPPORTED_RULE_DECODERS.get(rule_id)

    if expected_decoder is None:
        return {
            "scope_status": "unsupported",
            "rule_id": rule_id,
            "decoder_name": decoder_name,
            "expected_decoder": None,
            "reason_code": "RULE_NOT_IN_EVALUATED_SCOPE",
            "reason": (
                "Rule ID is not included in the configured "
                "MVP decision-engine scope."
            ),
        }

    if decoder_name != expected_decoder:
        return {
            "scope_status": "unsupported",
            "rule_id": rule_id,
            "decoder_name": decoder_name,
            "expected_decoder": expected_decoder,
            "reason_code": "DECODER_MISMATCH",
            "reason": (
                "Rule ID is configured in the MVP scope, but the decoder "
                "does not match the configured decoder for that rule."
            ),
        }

    return {
        "scope_status": "supported",
        "rule_id": rule_id,
        "decoder_name": decoder_name,
        "expected_decoder": expected_decoder,
        "reason_code": "RULE_AND_DECODER_SUPPORTED",
        "reason": (
            "Rule ID and decoder match the configured MVP scope. "
            "This confirms rule support only; it does not establish "
            "individual alert ground-truth availability or a triage verdict."
        ),
    }
