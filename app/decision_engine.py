
"""Evidence-based triage decisions for supported Wazuh rules."""

from __future__ import annotations

from datetime import datetime
import ipaddress
import re
from typing import Any
from urllib.parse import urlsplit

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
        "reason_code": "WEB_ERROR_BURST_EVIDENCE_VALIDATED",
        "decision_reason": (
            "The latest IIS payload and the supplied previous output were "
            "successfully parsed and contain HTTP 4xx responses. The Wazuh "
            "correlation warrants investigation."
        ),
        "limitations": [
            "The rule does not establish successful exploitation.",
            "Wazuh performs the source-IP correlation using its configured frequency and timeframe; this evaluator does not recalculate that threshold.",
            "previous_output may not contain every event used by Wazuh to trigger the correlation.",
            "Source IP and server IP consistency are supporting context, not verdict requirements.",
        ],
    },
    "31516": {
        "verdict": "Needs Review",
        "reason_code": "SENSITIVE_URL_EVIDENCE_REQUIRES_REVIEW",
        "decision_reason": (
            "The requested URL must be validated against the sensitive "
            "URL patterns configured in Wazuh Rule 31516."
        ),
        "limitations": [
            "A matching URL does not establish successful access or exploitation.",
            "HTTP response status must be interpreted separately.",
            "A URL mismatch does not establish benign intent.",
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

RULE_31516_URL_PATTERN = re.compile(
    r"\.swp$"
    r"|\.bak$"
    r"|/\.htaccess"
    r"|/server-status"
    r"|/\.ssh"
    r"|/\.history"
    r"|/wallet\.dat"
)

PLACEHOLDER_VALUES: dict[str, set[str]] = {
    "data.win.eventdata.targetUserName": {"none"},
    "data.win.eventdata.targetAccountName": {
        "-", "none", "null", "unknown", "n/a", "na"
    },
    "data.win.eventdata.oldAccountName": {
        "-", "none", "null", "unknown", "n/a", "na"
    },
    "data.win.eventdata.newAccountName": {
        "-", "none", "null", "unknown", "n/a", "na"
    },
    "data.win.eventdata.oldTargetUserName": {
        "-", "none", "null", "unknown", "n/a", "na"
    },
    "data.win.eventdata.newTargetUserName": {
        "-", "none", "null", "unknown", "n/a", "na"
    },
    "data.url": {"-", "none", "null", "unknown", "n/a", "na"},
}

RULE_60110_TARGET_USERNAME_PLACEHOLDERS = {
    "-", "none", "null", "unknown", "n/a", "na"
}

RULE_60111_TARGET_ACCOUNT_PLACEHOLDERS = {
    "-", "none", "null", "unknown", "n/a", "na"
}


def _get_nested(mapping: Any, *keys: str) -> Any:
    """Safely retrieve a nested dictionary value."""
    current = mapping

    for key in keys:
        if not isinstance(current, dict):
            return None
        current = current.get(key)

    return current


def _classify_evidence(
    field: str,
    value: Any,
    additional_placeholders: set[str] | None = None,
) -> str:
    """Classify evidence availability without modifying its raw value."""
    if value is None:
        return "unavailable"

    if isinstance(value, str):
        if not value.strip():
            return "unavailable"

        normalized_value = value.strip().casefold()

        placeholders = PLACEHOLDER_VALUES.get(field, set())

        if additional_placeholders:
            placeholders = placeholders | {
                item.casefold() for item in additional_placeholders
            }

        if normalized_value in placeholders:
            return "placeholder"

    return "available"


def _add_evidence(
    evidence: list[dict[str, Any]],
    field: str,
    value: Any,
    description: str,
    additional_placeholders: set[str] | None = None,
) -> None:
    """Append evidence with an explicit quality classification."""
    quality = _classify_evidence(
        field,
        value,
        additional_placeholders,
    )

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

def _parse_http_status(value: Any) -> int:
    """Parse an HTTP status value and reject placeholders or invalid values."""
    if isinstance(value, bool):
        raise ValueError("HTTP status must not be a boolean")

    if isinstance(value, int):
        status = value
    elif isinstance(value, str):
        candidate = value.strip()

        if not candidate:
            raise ValueError("HTTP status is unavailable or a placeholder")

        if candidate.casefold() in {
            "-", "none", "null", "unknown", "n/a", "na"
        }:
            raise ValueError("HTTP status is unavailable or a placeholder")

        if not candidate.isdigit():
            raise ValueError("HTTP status is not numeric")

        status = int(candidate)
    else:
        raise ValueError("HTTP status is unavailable or has an invalid type")

    if not 100 <= status <= 599:
        raise ValueError("HTTP status is outside the valid 100–599 range")

    return status


def _extract_url_path(value: Any) -> str:
    """Extract a URL path without decoding or broadening its matching."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError("URL is missing or is not a non-empty string")

    candidate = value.strip()

    if candidate.casefold() in {"-", "none", "null", "unknown", "n/a", "na"}:
        raise ValueError("URL is a placeholder")

    try:
        parsed = urlsplit(candidate)
    except ValueError as exc:
        raise ValueError(f"URL cannot be parsed: {exc}") from exc

    path = parsed.path

    if not path:
        raise ValueError("URL path is unavailable")

    return path


def _evaluate_rule_31101(
    normalized_alert: dict[str, Any],
    evidence: list[dict[str, Any]],
    detection_metadata: dict[str, Any],
) -> dict[str, Any]:
    """Evaluate Rule 31101 against a narrowly defined benign lab signature."""
    data = normalized_alert.get("data")
    if not isinstance(data, dict):
        data = {}

    decoder = normalized_alert.get("decoder")
    if not isinstance(decoder, dict):
        decoder = {}

    raw_decoder_name = decoder.get("name")
    raw_status = data.get("id")
    raw_url = data.get("url")

    issues: list[str] = []

    decoder_matches = (
        isinstance(raw_decoder_name, str)
        and raw_decoder_name.strip() == "web-accesslog-iis-default"
    )
    if decoder_matches:
        evidence.append({
            "field": "decoder.name",
            "value": raw_decoder_name,
            "quality": "available",
            "description": "Wazuh decoder associated with the IIS web access event.",
        })
    else:
        quality = (
            "unavailable"
            if raw_decoder_name is None or not str(raw_decoder_name).strip()
            else "mismatch"
        )
        evidence.append({
            "field": "decoder.name",
            "value": raw_decoder_name,
            "quality": quality,
            "description": "Wazuh decoder associated with the IIS web access event.",
            "interpretation": "The decoder does not match the configured IIS lab decoder.",
        })
        issues.append("Decoder is missing or does not match the IIS lab decoder")

    try:
        status = _parse_http_status(raw_status)
        evidence.append({
            "field": "data.id",
            "value": raw_status,
            "quality": "available",
            "description": "HTTP response status decoded by Wazuh.",
        })
    except ValueError as exc:
        status = None
        if raw_status is None:
            quality = "unavailable"
        elif isinstance(raw_status, str) and raw_status.strip().casefold() in {
            "", "-", "none", "null", "unknown", "n/a", "na"
        }:
            quality = "placeholder" if raw_status.strip() else "unavailable"
        else:
            quality = "invalid"
        evidence.append({
            "field": "data.id",
            "value": raw_status,
            "quality": quality,
            "description": "HTTP response status decoded by Wazuh.",
            "interpretation": str(exc),
        })
        issues.append(f"HTTP response status is unavailable or invalid: {exc}")

    try:
        url_path = _extract_url_path(raw_url)
        evidence.append({
            "field": "data.url",
            "value": raw_url,
            "quality": "available",
            "description": "Requested URL supplied by the Wazuh web decoder.",
        })
    except ValueError as exc:
        url_path = None
        if raw_url is None or (isinstance(raw_url, str) and not raw_url.strip()):
            quality = "unavailable"
        elif isinstance(raw_url, str) and raw_url.strip().casefold() in {
            "-", "none", "null", "unknown", "n/a", "na"
        }:
            quality = "placeholder"
        else:
            quality = "invalid"
        evidence.append({
            "field": "data.url",
            "value": raw_url,
            "quality": quality,
            "description": "Requested URL supplied by the Wazuh web decoder.",
            "interpretation": str(exc),
        })
        issues.append(f"Requested URL is unavailable or invalid: {exc}")

    benign_paths = {"/favicon.ico", "/robots.txt"}
    path_matches = url_path in benign_paths if url_path is not None else False
    status_matches = status == 404
    signature_matches = decoder_matches and status_matches and path_matches

    validation_summary = {
        "decoder_matches": decoder_matches,
        "http_status": status,
        "http_status_is_404": status_matches,
        "url_path": url_path,
        "url_path_is_known_benign_resource": path_matches,
        "signature_matched": signature_matches,
        "issues": issues,
        "signature_scope": "synthetic lab dataset; not a universal benign-traffic rule",
    }
    evidence.append({
        "field": "rule_31101_fp_validation",
        "value": validation_summary,
        "quality": "available" if signature_matches else "incomplete",
        "description": (
            "Validation of the narrow Rule 31101 known-benign lab signature."
        ),
    })

    decision = RULE_DECISIONS["31101"]

    if signature_matches:
        return {
            "processing_status": "analyzed",
            "verdict": "FP",
            "reason_code": "KNOWN_BENIGN_WEB_RESOURCE_REQUEST",
            "decision_reason": (
                "The alert matches the configured synthetic-lab signature: "
                "the IIS web decoder reported HTTP 404 for /favicon.ico or "
                "/robots.txt. This is a narrow lab-specific classification, "
                "not proof that every request to these paths is benign."
            ),
            "detection_metadata": detection_metadata,
            "evidence": evidence,
            "limitations": list(decision["limitations"]) + [
                "The known-benign resource signature is specific to this synthetic lab dataset and must not be generalized to production traffic without environment-specific validation.",
            ],
            "requires_analyst_review": True,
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

def _parse_iis_w3c_line(line: str) -> dict[str, Any]:
    """Parse IIS W3C log lines using the lab's confirmed field layout.

    Expected fields:
    date time s-ip cs-method cs-uri-stem cs-uri-query s-port
    cs-username c-ip cs(User-Agent) cs(Referer)
    sc-status sc-substatus sc-win32-status time-taken

    User-Agent and Referer may contain spaces. The final four tokens
    are therefore used to locate the response status fields.
    """

    if not isinstance(line, str) or not line.strip():
        raise ValueError("IIS log line is empty")

    tokens = line.split()

    # Nine fixed leading fields, two User-Agent/Referer fields,
    # and four trailing fields are expected at minimum.
    if len(tokens) < 15:
        raise ValueError(
            f"IIS log line has {len(tokens)} tokens; at least 15 are required"
        )

    try:
        datetime.strptime(
            f"{tokens[0]} {tokens[1]}",
            "%Y-%m-%d %H:%M:%S",
        )
    except ValueError as exc:
        raise ValueError("IIS date/time fields are invalid") from exc

    server_ip = tokens[2]
    method = tokens[3]
    uri_stem = tokens[4]
    uri_query = tokens[5]
    server_port = tokens[6]
    client_ip = tokens[8]

    # Validate IP fields. A dash means the value is unavailable.
    for field_name, value in (
        ("s-ip", server_ip),
        ("c-ip", client_ip),
    ):
        if value != "-":
            try:
                ipaddress.ip_address(value)
            except ValueError as exc:
                raise ValueError(
                    f"IIS {field_name} field is not a valid IP address"
                ) from exc

    # Method and URI are supporting fields, not mandatory evidence.
    method = None if method == "-" else method
    uri_stem = None if uri_stem == "-" else uri_stem

    if server_port != "-":
        if not server_port.isdigit():
            raise ValueError("IIS s-port field is not numeric")

        if not 1 <= int(server_port) <= 65535:
            raise ValueError("IIS s-port is outside the valid 1–65535 range")

    # Validate the four trailing W3C fields.
    status_token, substatus_token, win32_token, time_taken_token = tokens[-4:]

    if not status_token.isdigit():
        raise ValueError("IIS sc-status field is not numeric")

    status = int(status_token)

    if not 100 <= status <= 599:
        raise ValueError("IIS sc-status is outside the valid 100–599 range")

    for field_name, value in (
        ("sc-substatus", substatus_token),
        ("sc-win32-status", win32_token),
        ("time-taken", time_taken_token),
    ):
        if not value.isdigit():
            raise ValueError(
                f"IIS {field_name} field is not a non-negative integer"
            )

    if uri_stem is None:
        url = None
    elif uri_query != "-":
        separator = "" if uri_query.startswith("?") else "?"
        url = f"{uri_stem}{separator}{uri_query}"
    else:
        url = uri_stem

    return {
        "date": tokens[0],
        "time": tokens[1],
        "server_ip": server_ip if server_ip != "-" else None,
        "method": method,
        "url": url,
        "client_ip": client_ip if client_ip != "-" else None,
        "status": status,
        "substatus": substatus_token,
        "win32_status": win32_token,
        "time_taken": time_taken_token,
    }



def _build_rule_31151_ip_context(
    normalized_alert: dict[str, Any],
    latest_payload: dict[str, Any] | None,
    previous_payloads: list[dict[str, Any]],
) -> dict[str, Any]:
    """Build secondary IP context. IP differences never determine the verdict."""
    data = normalized_alert.get("data")
    if not isinstance(data, dict):
        data = {}

    agent = normalized_alert.get("agent")
    if not isinstance(agent, dict):
        agent = {}

    alert_client_ip = data.get("srcip")
    agent_ip = agent.get("ip")

    latest_client_ip = (
        latest_payload.get("client_ip") if latest_payload else None
    )
    latest_server_ip = (
        latest_payload.get("server_ip") if latest_payload else None
    )

    previous_client_ips = {
        item["client_ip"]
        for item in previous_payloads
        if item.get("client_ip")
    }

    all_client_ips = set(previous_client_ips)
    if latest_client_ip:
        all_client_ips.add(latest_client_ip)

    anomalies: list[str] = []

    data_srcip_match = None
    if alert_client_ip and latest_client_ip:
        data_srcip_match = alert_client_ip == latest_client_ip
        if not data_srcip_match:
            anomalies.append(
                "data.srcip differs from the latest IIS c-ip value"
            )

    client_ip_consistent = None
    if len(all_client_ips) > 1:
        client_ip_consistent = False
        anomalies.append(
            "Client IP values vary between the latest payload and previous_output"
        )
    elif all_client_ips:
        client_ip_consistent = True

    agent_server_ip_match = None
    if agent_ip and latest_server_ip:
        agent_server_ip_match = agent_ip == latest_server_ip
        if not agent_server_ip_match:
            anomalies.append(
                "agent.ip differs from the latest IIS s-ip value"
            )

    return {
        "role": "secondary",
        "data_srcip_matches_latest_c_ip": data_srcip_match,
        "client_ip_consistent_across_payloads": client_ip_consistent,
        "agent_ip_matches_latest_s_ip": agent_server_ip_match,
        "anomalies": anomalies,
        "interpretation": (
            "IP comparisons provide supporting context only and do not "
            "change the Rule 31151 verdict."
        ),
    }


def _evaluate_rule_31151(
    normalized_alert: dict[str, Any],
    evidence: list[dict[str, Any]],
    detection_metadata: dict[str, Any],
) -> dict[str, Any]:
    """Evaluate Rule 31151 using the latest payload and previous_output."""
    issues: list[str] = []
    latest_payload: dict[str, Any] | None = None
    previous_payloads: list[dict[str, Any]] = []

    full_log = normalized_alert.get("full_log")

    if not isinstance(full_log, str) or not full_log.strip():
        issues.append("Latest full_log payload is missing or empty")
    else:
        try:
            latest_payload = _parse_iis_w3c_line(full_log)
            evidence.append({
                "field": "full_log",
                "value": full_log,
                "quality": "available",
                "description": "Raw IIS W3C payload for the latest alert.",
            })
        except ValueError as exc:
            issues.append(f"Latest full_log cannot be parsed: {exc}")
            evidence.append({
                "field": "full_log",
                "value": full_log,
                "quality": "malformed",
                "description": "Raw IIS W3C payload for the latest alert.",
                "interpretation": str(exc),
            })

    data = normalized_alert.get("data")
    if not isinstance(data, dict):
        data = {}

    raw_data_status = data.get("id")

    try:
        data_status = _parse_http_status(raw_data_status)
        evidence.append({
            "field": "data.id",
            "value": raw_data_status,
            "quality": "available",
            "description": "HTTP response status decoded by Wazuh.",
        })
    except ValueError as exc:
        data_status = None

        if raw_data_status is None:
            quality = "unavailable"
        elif isinstance(raw_data_status, str):
            normalized_status = raw_data_status.strip().casefold()

            if not normalized_status:
                quality = "unavailable"
            elif normalized_status in {
                "-", "none", "null", "unknown", "n/a", "na"
            }:
                quality = "placeholder"
            else:
                quality = "invalid"
        else:
            quality = "invalid"

        evidence.append({
            "field": "data.id",
            "value": raw_data_status,
            "quality": quality,
            "description": "HTTP response status decoded by Wazuh.",
            "interpretation": str(exc),
        })
        issues.append(f"Decoded HTTP status is invalid: {exc}")

    if latest_payload is not None:
        latest_status = latest_payload["status"]

        if not 400 <= latest_status <= 499:
            issues.append(
                f"Latest IIS payload has non-4xx HTTP status {latest_status}"
            )

        if data_status is not None and data_status != latest_status:
            issues.append(
                "Decoded HTTP status does not match the latest IIS "
                f"payload status ({data_status} != {latest_status})"
            )

    raw_previous_output = normalized_alert.get("previous_output")

    if not isinstance(raw_previous_output, str):
        issues.append("previous_output is missing or is not a string")
    elif not raw_previous_output.strip():
        issues.append("previous_output is empty")
    else:
        previous_lines = raw_previous_output.splitlines()

        if not previous_lines:
            issues.append("previous_output contains no log entries")
        else:
            for index, line in enumerate(previous_lines, start=1):
                try:
                    parsed = _parse_iis_w3c_line(line)
                    previous_payloads.append(parsed)

                    if not 400 <= parsed["status"] <= 499:
                        issues.append(
                            f"previous_output line {index} has non-4xx "
                            f"HTTP status {parsed['status']}"
                        )
                except ValueError as exc:
                    issues.append(
                        f"previous_output line {index} cannot be parsed: {exc}"
                    )

    if previous_payloads:
        evidence.append({
            "field": "parsed_previous_output",
            "value": [
                {
                    "status": item["status"],
                    "client_ip": item["client_ip"],
                    "server_ip": item["server_ip"],
                    "method": item["method"],
                    "url": item["url"],
                }
                for item in previous_payloads
            ],
            "quality": (
                "available"
                if len(previous_payloads)
                == len(raw_previous_output.splitlines())
                else "partial"
            ),
            "description": (
                "Structured representation of successfully parsed "
                "previous IIS W3C log entries."
            ),
        })

    ip_context = _build_rule_31151_ip_context(
        normalized_alert,
        latest_payload,
        previous_payloads,
    )

    evidence.append({
        "field": "source_ip_correlation",
        "value": ip_context,
        "quality": "supporting",
        "description": (
            "Secondary comparison of client and server IP values. "
            "This evidence does not determine the verdict."
        ),
    })

    validation_summary = {
        "latest_payload_parsed": latest_payload is not None,
        "latest_status_is_4xx": (
            latest_payload is not None
            and 400 <= latest_payload["status"] <= 499
        ),
        "decoded_status_parsed": data_status is not None,
        "decoded_status_matches_latest": (
            data_status is not None
            and latest_payload is not None
            and data_status == latest_payload["status"]
        ),

        "previous_output_entries_parsed": len(previous_payloads),
        "previous_output_entries_total": (
            len(raw_previous_output.splitlines())
            if isinstance(raw_previous_output, str)
            else 0
        ),
        "previous_output_all_parsed": (
            isinstance(raw_previous_output, str)
            and bool(raw_previous_output.strip())
            and len(previous_payloads)
            == len(raw_previous_output.splitlines())
        ),
        "previous_output_all_4xx": (
            bool(previous_payloads)
            and len(previous_payloads)
            == len(raw_previous_output.splitlines())
            and all(
                400 <= item["status"] <= 499
                for item in previous_payloads
            )
        ),

        "previous_output_present": (
            isinstance(raw_previous_output, str)
            and bool(raw_previous_output.strip())
        ),
        "issues": issues,
    }

    evidence.append({
        "field": "rule_31151_validation",
        "value": validation_summary,
        "quality": "available" if not issues else "incomplete",
        "description": (
            "Validation result for the primary evidence required "
            "by the Rule 31151 evaluator."
        ),
    })

    decision = RULE_DECISIONS["31151"]

    if issues:
        return {
            "processing_status": "analyzed",
            "verdict": "Needs Review",
            "reason_code": "WEB_ERROR_BURST_EVIDENCE_REQUIRES_REVIEW",
            "decision_reason": (
                "The primary evidence for Rule 31151 is incomplete, "
                "malformed, or contradictory. Analyst verification is "
                "required before the alert can be treated as validated."
            ),
            "detection_metadata": detection_metadata,
            "evidence": evidence,
            "limitations": list(decision["limitations"]),
            "requires_analyst_review": True,
        }

    return {
        "processing_status": "analyzed",
        "verdict": "Notify",
        "reason_code": decision["reason_code"],
        "decision_reason": decision["decision_reason"],
        "detection_metadata": detection_metadata,
        "evidence": evidence,
        "limitations": list(decision["limitations"]),
        "requires_analyst_review": True,
    }

def _evaluate_rule_31516(
    normalized_alert: dict[str, Any],
    evidence: list[dict[str, Any]],
    detection_metadata: dict[str, Any],
) -> dict[str, Any]:
    """Evaluate Rule 31516 using its configured sensitive URL patterns."""
    data = normalized_alert.get("data")

    if not isinstance(data, dict):
        data = {}

    raw_url = data.get("url")
    url_quality = _classify_evidence("data.url", raw_url)

    matched = False
    issue = None
    normalized_url = None

    if url_quality == "unavailable":
        issue = "Requested URL is missing or empty"

    elif url_quality == "placeholder":
        issue = "Requested URL contains a placeholder value"

    elif not isinstance(raw_url, str):
        url_quality = "invalid"
        issue = "Requested URL is not a string"

    else:
        normalized_url = raw_url.strip()

        if RULE_31516_URL_PATTERN.search(normalized_url):
            matched = True
        else:
            issue = (
                "Requested URL does not match any configured "
                "sensitive URL pattern"
            )

    validation_summary = {
        "url_quality": url_quality,
        "url_available": normalized_url is not None,
        "sensitive_url_pattern_matched": matched,
        "matched_pattern": (
            RULE_31516_URL_PATTERN.pattern if matched else None
        ),
        "issues": [] if issue is None else [issue],
    }

    evidence.append({
        "field": "rule_31516_validation",
        "value": validation_summary,
        "quality": "available" if matched else "incomplete",
        "description": (
            "Validation result for the primary URL evidence required "
            "by the Rule 31516 evaluator."
        ),
    })

    decision = RULE_DECISIONS["31516"]

    if not matched:
        return {
            "processing_status": "analyzed",
            "verdict": "Needs Review",
            "reason_code": "SENSITIVE_URL_EVIDENCE_REQUIRES_REVIEW",
            "decision_reason": (
                "The requested URL is unavailable, invalid, contains a "
                "placeholder, or does not match the configured sensitive "
                "URL patterns. Analyst verification is required."
            ),
            "detection_metadata": detection_metadata,
            "evidence": evidence,
            "limitations": list(decision["limitations"]),
            "requires_analyst_review": True,
        }

    return {
        "processing_status": "analyzed",
        "verdict": "Notify",
        "reason_code": "SENSITIVE_URL_ACCESS_DETECTED",
        "decision_reason": (
            "The requested URL matches a sensitive URL pattern configured "
            "in Wazuh Rule 31516. The attempted access warrants investigation."
        ),
        "detection_metadata": detection_metadata,
        "evidence": evidence,
        "limitations": list(decision["limitations"]),
        "requires_analyst_review": True,
    }


def _evaluate_rule_60109(
    normalized_alert: dict[str, Any],
    evidence: list[dict[str, Any]],
    detection_metadata: dict[str, Any],
) -> dict[str, Any]:
    """Evaluate Windows account creation and enablement events."""

    data = normalized_alert.get("data")
    if not isinstance(data, dict):
        data = {}

    win = data.get("win")
    if not isinstance(win, dict):
        win = {}

    win_system = win.get("system")
    if not isinstance(win_system, dict):
        win_system = {}

    win_eventdata = win.get("eventdata")
    if not isinstance(win_eventdata, dict):
        win_eventdata = {}

    raw_event_id = win_system.get("eventID")
    raw_target = win_eventdata.get("targetUserName")

    supported_events = {
        624: "Legacy user account created",
        626: "Legacy user account enabled",
        4720: "User account created",
        4722: "User account enabled",
    }

    event_id = None

    if isinstance(raw_event_id, int) and not isinstance(raw_event_id, bool):
        event_id = raw_event_id
    elif isinstance(raw_event_id, str) and raw_event_id.strip().isdigit():
        event_id = int(raw_event_id.strip())

    event_id_supported = event_id in supported_events

    target_quality = _classify_evidence(
        "data.win.eventdata.targetUserName",
        raw_target,
    )

    target_valid = (
        isinstance(raw_target, str)
        and target_quality == "available"
    )

    issues = []

    if not event_id_supported:
        issues.append("Event ID is missing, invalid, or unsupported")

    if not target_valid:
        issues.append(
            "Target account name is missing, invalid, or a placeholder"
        )

    validation_summary = {
        "event_id": raw_event_id,
        "event_id_supported": event_id_supported,
        "event_type": (
            supported_events[event_id]
            if event_id_supported
            else None
        ),
        "target_account_quality": target_quality,
        "target_account_available": target_valid,
        "issues": issues,
        "authorization_verified": False,
    }

    evidence.append({
        "field": "rule_60109_validation",
        "value": validation_summary,
        "quality": (
            "available"
            if event_id_supported and target_valid
            else "incomplete"
        ),
        "description": (
            "Validation of the Windows account creation or enablement "
            "event and its target account."
        ),
    })

    decision = RULE_DECISIONS["60109"]

    if event_id_supported and target_valid:
        reason_code = "ACCOUNT_CHANGE_AUTHORIZATION_UNVERIFIED"
        decision_reason = (
            "A supported Windows account creation or enablement event "
            "and its target account were identified. However, the alert "
            "does not establish whether the account change was authorized."
        )
    else:
        reason_code = "ACCOUNT_CHANGE_EVIDENCE_INCOMPLETE"
        decision_reason = (
            "The event ID or target account evidence is missing, invalid, "
            "or unsupported. Analyst verification is required."
        )

    return {
        "processing_status": "analyzed",
        "verdict": "Needs Review",
        "reason_code": reason_code,
        "decision_reason": decision_reason,
        "detection_metadata": detection_metadata,
        "evidence": evidence,
        "limitations": list(decision["limitations"]),
        "requires_analyst_review": True,
    }

def _evaluate_rule_60110(
    normalized_alert: dict[str, Any],
    evidence: list[dict[str, Any]],
    detection_metadata: dict[str, Any],
) -> dict[str, Any]:
    """Evaluate Windows account modification events."""

    data = normalized_alert.get("data")
    if not isinstance(data, dict):
        data = {}

    win_system = _get_nested(data, "win", "system")
    win_eventdata = _get_nested(data, "win", "eventdata")

    if not isinstance(win_system, dict):
        win_system = {}

    if not isinstance(win_eventdata, dict):
        win_eventdata = {}

    raw_event_id = win_system.get("eventID")

    event_id = None

    if isinstance(raw_event_id, int) and not isinstance(raw_event_id, bool):
        event_id = raw_event_id
    elif isinstance(raw_event_id, str) and raw_event_id.strip().isdigit():
        event_id = int(raw_event_id.strip())

    supported_events = {
        628: {
            "type": "Legacy user account password set",
            "required": ("targetAccountName",),
        },
        642: {
            "type": "Legacy user account changed",
            "required": ("targetAccountName",),
        },
        685: {
            "type": "Legacy account name changed",
            "required": ("oldAccountName", "newAccountName"),
        },
        4738: {
            "type": "User account changed",
            "required": ("targetUserName",),
        },
        4781: {
            "type": "Account name changed",
            "required": ("oldTargetUserName", "newTargetUserName"),
        },
    }

    event_config = supported_events.get(event_id)
    event_id_supported = event_config is not None

    field_paths = {
        "targetAccountName": "data.win.eventdata.targetAccountName",
        "targetUserName": "data.win.eventdata.targetUserName",
        "oldAccountName": "data.win.eventdata.oldAccountName",
        "newAccountName": "data.win.eventdata.newAccountName",
        "oldTargetUserName": "data.win.eventdata.oldTargetUserName",
        "newTargetUserName": "data.win.eventdata.newTargetUserName",
    }

    field_values = {
        key: win_eventdata.get(key)
        for key in field_paths
    }

    field_qualities = {
        key: _classify_evidence(
            field_paths[key],
            value,
            (
                RULE_60110_TARGET_USERNAME_PLACEHOLDERS
                if key == "targetUserName"
                else None
            ),
        )
        for key, value in field_values.items()
    }


    required_fields = (
        event_config["required"]
        if event_config is not None
        else ()
    )

    required_fields_available = (
        event_id_supported
        and all(
            isinstance(field_values[field], str)
            and field_qualities[field] == "available"
            for field in required_fields
        )
    )

    issues = []

    if not event_id_supported:
        issues.append("Event ID is missing, invalid, or unsupported")
    else:
        for field in required_fields:
            if not (
                isinstance(field_values[field], str)
                and field_qualities[field] == "available"
            ):
                issues.append(
                    f"Required evidence {field} is missing, invalid, or a placeholder"
                )

    changed_attribute_fields = (
        "oldUacValue",
        "newUacValue",
        "userAccountControl",
        "passwordLastSet",
        "samAccountName",
        "displayName",
        "userPrincipalName",
        "allowedToDelegateTo",
        "sidHistory",
    )

    available_change_details = [
        field
        for field in changed_attribute_fields
        if _classify_evidence(
            f"data.win.eventdata.{field}",
            win_eventdata.get(field),
        ) == "available"
    ]

    validation_summary = {
        "event_id": raw_event_id,
        "event_id_supported": event_id_supported,
        "event_type": (
            event_config["type"]
            if event_config is not None
            else None
        ),
        "required_fields": list(required_fields),
        "field_quality": field_qualities,
        "required_fields_available": required_fields_available,
        "change_detail_quality": (
            "available"
            if available_change_details
            else "unavailable"
        ),
        "available_change_details": available_change_details,
        "issues": issues,
        "authorization_verified": False,
    }

    evidence.append({
        "field": "rule_60110_validation",
        "value": validation_summary,
        "quality": (
            "available"
            if required_fields_available
            else "incomplete"
        ),
        "description": (
            "Validation of the Windows account modification event "
            "and its required account identity evidence."
        ),
    })

    decision = RULE_DECISIONS["60110"]

    if required_fields_available:
        reason_code = "ACCOUNT_MODIFICATION_AUTHORIZATION_UNVERIFIED"
        decision_reason = (
            "A supported Windows account modification event and its "
            "required account identity evidence were identified. "
            "However, the alert does not establish whether the "
            "modification was authorized."
        )
    else:
        reason_code = "ACCOUNT_MODIFICATION_EVIDENCE_INCOMPLETE"
        decision_reason = (
            "The event ID or required account identity evidence is "
            "missing, invalid, or unsupported. Analyst verification "
            "is required."
        )

    return {
        "processing_status": "analyzed",
        "verdict": "Needs Review",
        "reason_code": reason_code,
        "decision_reason": decision_reason,
        "detection_metadata": detection_metadata,
        "evidence": evidence,
        "limitations": list(decision["limitations"]),
        "requires_analyst_review": True,
    }

def _evaluate_rule_60111(
    normalized_alert: dict[str, Any],
    evidence: list[dict[str, Any]],
    detection_metadata: dict[str, Any],
) -> dict[str, Any]:
    """Evaluate Windows account disablement and deletion events."""

    data = normalized_alert.get("data")
    if not isinstance(data, dict):
        data = {}

    win_system = _get_nested(data, "win", "system")
    win_eventdata = _get_nested(data, "win", "eventdata")

    if not isinstance(win_system, dict):
        win_system = {}

    if not isinstance(win_eventdata, dict):
        win_eventdata = {}

    raw_event_id = win_system.get("eventID")

    event_id = None

    if isinstance(raw_event_id, int) and not isinstance(raw_event_id, bool):
        event_id = raw_event_id
    elif isinstance(raw_event_id, str) and raw_event_id.strip().isdigit():
        event_id = int(raw_event_id.strip())

    supported_events = {
        629: {
            "type": "Legacy user account disabled",
            "target_field": "targetAccountName",
        },
        630: {
            "type": "Legacy user account deleted",
            "target_field": "targetAccountName",
        },
        4725: {
            "type": "User account disabled",
            "target_field": "targetUserName",
        },
        4726: {
            "type": "User account deleted",
            "target_field": "targetUserName",
        },
    }

    event_config = supported_events.get(event_id)
    event_id_supported = event_config is not None

    target_field = (
        event_config["target_field"]
        if event_config is not None
        else None
    )

    raw_target = (
        win_eventdata.get(target_field)
        if target_field is not None
        else None
    )

    target_field_path = (
        f"data.win.eventdata.{target_field}"
        if target_field is not None
        else None
    )

    target_quality = (
        _classify_evidence(
            target_field_path,
            raw_target,
            RULE_60111_TARGET_ACCOUNT_PLACEHOLDERS,
        )
        if target_field_path is not None
        else "unavailable"
    )

    target_valid = (
        isinstance(raw_target, str)
        and target_quality == "available"
    )

    issues = []

    if not event_id_supported:
        issues.append("Event ID is missing, invalid, or unsupported")

    if not target_valid:
        issues.append(
            "Required target account name is missing, invalid, or a placeholder"
        )

    validation_summary = {
        "event_id": raw_event_id,
        "event_id_supported": event_id_supported,
        "event_type": (
            event_config["type"]
            if event_config is not None
            else None
        ),
        "target_field": target_field,
        "target_account_quality": target_quality,
        "target_account_available": target_valid,
        "issues": issues,
        "authorization_verified": False,
    }

    evidence.append({
        "field": "rule_60111_validation",
        "value": validation_summary,
        "quality": (
            "available"
            if event_id_supported and target_valid
            else "incomplete"
        ),
        "description": (
            "Validation of the Windows account disablement or deletion "
            "event and its required target account identity."
        ),
    })

    decision = RULE_DECISIONS["60111"]

    if event_id_supported and target_valid:
        reason_code = (
            "ACCOUNT_DISABLEMENT_OR_DELETION_AUTHORIZATION_UNVERIFIED"
        )
        decision_reason = (
            "A supported Windows account disablement or deletion event "
            "and its required target account identity were identified. "
            "However, the alert does not establish whether the account "
            "change was authorized."
        )
    else:
        reason_code = (
            "ACCOUNT_DISABLEMENT_OR_DELETION_EVIDENCE_INCOMPLETE"
        )
        decision_reason = (
            "The event ID or required target account evidence is missing, "
            "invalid, or unsupported. Analyst verification is required."
        )

    return {
        "processing_status": "analyzed",
        "verdict": "Needs Review",
        "reason_code": reason_code,
        "decision_reason": decision_reason,
        "detection_metadata": detection_metadata,
        "evidence": evidence,
        "limitations": list(decision["limitations"]),
        "requires_analyst_review": True,
    }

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
            ("srcip", "data.srcip", "Client source IP address."),
            ("id", "data.id", "HTTP response status or related web event field."),
            ("url", "data.url", "Requested URL."),
            ("user_agent", "data.user_agent", "HTTP User-Agent value."),
        )

        for key, field, description in web_fields:
            if rule_id == "31151" and key == "id":
                continue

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
                "Raw previous IIS output supplied by Wazuh.",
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
            _add_evidence(
                evidence,
                field,
                value,
                description,
                (
                    RULE_60110_TARGET_USERNAME_PLACEHOLDERS
                    if rule_id == "60110" and key == "targetUserName"
                    else RULE_60111_TARGET_ACCOUNT_PLACEHOLDERS
                    if rule_id == "60111" and key == "targetUserName"
                    else None
                ),
            )

        if rule_id == "60110":
            additional_fields = (
                (
                    "targetAccountName",
                    "Target account name from legacy Windows events.",
                ),
                ("oldAccountName", "Previous account name from legacy rename events."),
                ("newAccountName", "New account name from legacy rename events."),
                ("oldTargetUserName", "Previous target account name."),
                ("newTargetUserName", "New target account name."),
                ("targetAccountID", "Target account identifier from legacy events."),
                ("callerUserName", "Actor account name from legacy events."),
                ("callerDomain", "Actor domain from legacy events."),
                ("callerLogonID", "Actor logon session ID from legacy events."),
                ("oldUacValue", "Previous user account control value."),
                ("newUacValue", "New user account control value."),
                ("userAccountControl", "User account control attributes."),
                ("passwordLastSet", "Password last-set attribute."),
                ("samAccountName", "SAM account name attribute."),
                ("displayName", "Display name attribute."),
                ("userPrincipalName", "User principal name attribute."),
                ("allowedToDelegateTo", "Delegation attribute."),
                ("sidHistory", "SID history attribute."),
            )

            for key, description in additional_fields:
                field = f"data.win.eventdata.{key}"
                value = win_eventdata.get(key)

                _add_evidence(
                    evidence,
                    field,
                    value,
                    description,
                )
        if rule_id == "60111":
            _add_evidence(
                evidence,
                "data.win.eventdata.targetAccountName",
                win_eventdata.get("targetAccountName"),
                "Target account name from legacy Windows events.",
                RULE_60111_TARGET_ACCOUNT_PLACEHOLDERS,
            )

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
            _add_evidence(
                evidence,
                field,
                value,
                description,
                (
                    RULE_60110_TARGET_USERNAME_PLACEHOLDERS
                    if rule_id == "60110" and key == "targetUserName"
                    else RULE_60111_TARGET_ACCOUNT_PLACEHOLDERS
                    if rule_id == "60111" and key == "targetUserName"
                    else None
                ),
            )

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
            _add_evidence(
                evidence,
                field,
                value,
                description,
                (
                    RULE_60110_TARGET_USERNAME_PLACEHOLDERS
                    if rule_id == "60110" and key == "targetUserName"
                    else RULE_60111_TARGET_ACCOUNT_PLACEHOLDERS
                    if rule_id == "60111" and key == "targetUserName"
                    else None
                ),
            )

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
            _add_evidence(
                evidence,
                field,
                value,
                description,
                (
                    RULE_60110_TARGET_USERNAME_PLACEHOLDERS
                    if rule_id == "60110" and key == "targetUserName"
                    else RULE_60111_TARGET_ACCOUNT_PLACEHOLDERS
                    if rule_id == "60111" and key == "targetUserName"
                    else None
                ),
            )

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
            _add_evidence(
                evidence,
                field,
                value,
                description,
                (
                    RULE_60110_TARGET_USERNAME_PLACEHOLDERS
                    if rule_id == "60110" and key == "targetUserName"
                    else RULE_60111_TARGET_ACCOUNT_PLACEHOLDERS
                    if rule_id == "60111" and key == "targetUserName"
                    else None
                ),
            )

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

    if rule_id == "31101":
        return _evaluate_rule_31101(
            normalized_alert,
            evidence,
            detection_metadata,
        )

    if rule_id == "31151":
        return _evaluate_rule_31151(
            normalized_alert,
            evidence,
            detection_metadata,
        )

    if rule_id == "31516":
        return _evaluate_rule_31516(
            normalized_alert,
            evidence,
            detection_metadata,
        )
    if rule_id == "60109":
        return _evaluate_rule_60109(
            normalized_alert,
            evidence,
            detection_metadata,
        )
    if rule_id == "60110":
        return _evaluate_rule_60110(
            normalized_alert,
            evidence,
            detection_metadata,
        )
    if rule_id == "60111":
        return _evaluate_rule_60111(
            normalized_alert,
            evidence,
            detection_metadata,
        )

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
