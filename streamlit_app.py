"""Streamlit interface for the Alert-Triage Decision-Support Tool."""

import json

import streamlit as st

from app.analyzer import analyze_alert


st.set_page_config(
    page_title="Alert Triage",
    page_icon="🛡️",
    layout="wide",
)

st.title("Alert-Triage Decision-Support Tool")
st.caption("Local proof of concept — single Wazuh alert analysis")

st.warning(
    "This tool provides decision support, not an autonomous final decision. "
    "Analyst review requirements must be considered separately from the verdict."
)

DEFAULT_JSON = """{
  "timestamp": "2026-10-10T02:05:44.045+0000",
  "rule": {
    "id": "60204",
    "level": 5,
    "description": "Example Wazuh rule.",
    "firedtimes": 1
  },
  "agent": {
    "id": "001",
    "name": "WIN-ENDPOINT"
  },
  "id": "1791597944.0",
  "decoder": {
    "name": "windows_eventchannel"
  },
  "data": {
    "url": "/example"
  },
  "location": "test-location"
}"""


def display_similar_alerts(result):
    """Display historical similarity results independently of triage verdict."""

    st.divider()
    st.subheader("Similar Historical Alerts")

    st.caption(
        "These records are historical references retrieved using feature "
        "similarity. They do not determine or modify the current alert's verdict."
    )

    similarity_status = result.get("similarity_status")

    if similarity_status == "unavailable":
        st.warning(
            "Historical similarity retrieval is currently unavailable. "
            "The triage decision above was generated independently and remains unchanged."
        )
        return

    if similarity_status != "success":
        st.info(
            "No similarity retrieval status was returned for this analysis."
        )
        return

    similar_alerts = result.get("similar_alerts", [])

    if not similar_alerts:
        st.info(
            "No similar historical alerts were returned for this input."
        )
        return

    st.write(f"Retrieved {min(len(similar_alerts), 5)} historical reference(s).")

    for index, item in enumerate(similar_alerts[:5], start=1):
        similarity = item.get("similarity")
        try:
            similarity_display = f"{float(similarity):.4f}"
        except (TypeError, ValueError):
            similarity_display = "Unavailable"

        historical_id = item.get("historical_alert_id") or "Unavailable"
        rule_id = item.get("rule_id") or "Unavailable"
        description = item.get("rule_description") or "Unavailable"

        with st.expander(
            f"#{index} — Rule {rule_id} | Similarity: {similarity_display}"
        ):
            col1, col2 = st.columns(2)
            col1.metric("Cosine similarity", similarity_display)
            col2.metric("Historical alert ID", historical_id)

            st.markdown("**Historical alert metadata**")

            metadata = {
                "Timestamp": item.get("timestamp"),
                "Rule ID": rule_id,
                "Rule description": description,
                "Source IP": item.get("source_ip"),
            }
            st.json(metadata)

            st.markdown("**Historical dataset annotations**")
            st.caption(
                "The following labels describe the historical dataset record. "
                "They are not the verdict or ground truth of the current alert."
            )

            annotations = {
                "Historical category": item.get("historical_category"),
                "Historical label": item.get("historical_label"),
            }
            st.json(annotations)

    st.info(
        "Cosine similarity is a measure of feature-vector similarity, "
        "not a probability, confidence score, or proof of shared malicious intent. "
        "Review the underlying alert evidence before drawing conclusions."
    )


st.subheader("Wazuh alert input")

alert_json = st.text_area(
    "Paste one Wazuh alert in JSON format",
    value=DEFAULT_JSON,
    height=320,
    help="Input must be a single JSON object representing a Wazuh alert.",
)

if st.button("Analyze alert", type="primary"):
    st.session_state.pop("analysis_result", None)

    try:
        alert = json.loads(alert_json)
    except json.JSONDecodeError as exc:
        st.error(
            f"Invalid JSON at line {exc.lineno}, "
            f"column {exc.colno}: {exc.msg}"
        )
    else:
        if not isinstance(alert, dict):
            st.error("Invalid input: the JSON root must be an object.")
        else:
            try:
                result = analyze_alert(alert)
            except Exception as exc:
                st.error(
                    "Unexpected application error. "
                    f"{type(exc).__name__}: {exc}"
                )
            else:
                st.session_state["analysis_result"] = result

if "analysis_result" in st.session_state:
    result = st.session_state["analysis_result"]

    st.divider()
    st.subheader("Analysis result")

    status = result.get("processing_status", "unknown")
    alert_id = result.get("alert_id") or "Unavailable"

    col1, col2 = st.columns(2)
    col1.metric("Processing status", status.replace("_", " ").title())
    col2.metric("Alert ID", alert_id)

    if status == "analyzed":
        verdict = result.get("verdict", "Unavailable")
        requires_review = result.get("requires_analyst_review")

        st.subheader("Triage decision")

        decision_col, review_col = st.columns(2)
        decision_col.metric("Verdict", verdict)

        if requires_review is True:
            review_col.error("Analyst review required")
        elif requires_review is False:
            review_col.success("No additional review flag")
        else:
            review_col.warning("Review requirement unavailable")

        st.markdown("**Reason code**")
        st.code(str(result.get("reason_code", "Unavailable")))

        st.markdown("**Decision reason**")
        st.write(result.get("decision_reason", "Unavailable"))

        st.markdown("**Detection metadata**")
        st.json(result.get("detection_metadata", {}))

        st.markdown("**Evidence**")
        evidence = result.get("evidence", [])
        if evidence:
            st.json(evidence)
        else:
            st.info("No evidence items were returned by the evaluator.")

        st.markdown("**Limitations**")
        limitations = result.get("limitations", [])
        if limitations:
            for limitation in limitations:
                st.markdown(f"- {limitation}")
        else:
            st.info("No limitations were returned.")

        display_similar_alerts(result)

        with st.expander("Scope information"):
            st.json(result.get("scope", {}))

        with st.expander("Normalized alert payload"):
            st.json(result.get("normalized", {}))

    elif status == "unsupported":
        st.warning(
            "This alert is outside the configured MVP evaluation scope."
        )
        st.markdown("**Scope information**")
        st.json(result.get("scope", {}))

        st.info(
            "No triage verdict was generated. Unsupported alerts must not "
            "be interpreted as false positives."
        )

        with st.expander("Normalized alert payload"):
            st.json(result.get("normalized", {}))

    elif status == "invalid_input":
        st.error("The alert failed input validation.")

        errors = result.get("errors", [])
        if errors:
            for error in errors:
                st.markdown(f"- {error}")
        else:
            st.info("No validation details were returned.")

        st.info("No triage verdict was generated.")

    else:
        st.error(f"Unknown processing status: {status}")
        st.json(result)
