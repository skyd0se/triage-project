
import unittest
from unittest.mock import patch

from app.analyzer import analyze_alert, analyze_batch


def base_alert(rule_id="31101", decoder_name="web-accesslog-iis-default"):
    return {
        "timestamp": "2026-10-10T02:05:44.045+0000",
        "rule": {
            "id": rule_id,
            "level": 5,
            "description": "Example Wazuh rule.",
            "firedtimes": 1,
        },
        "agent": {
            "id": "001",
            "name": "WIN-ENDPOINT",
        },
        "id": "1791597944.0",
        "decoder": {
            "name": decoder_name,
        },
        "data": {
            "url": "/example",
        },
        "location": "test-location",
    }


class AnalyzeAlertTests(unittest.TestCase):

    def test_supported_alert_is_analyzed(self):
        result = analyze_alert(base_alert())

        self.assertEqual(result["processing_status"], "analyzed")
        self.assertEqual(result["scope"]["scope_status"], "supported")
        self.assertEqual(result["verdict"], "Needs Review")
        self.assertIn("normalized", result)
        self.assertIn("evidence", result)
        self.assertIn("limitations", result)

    def test_unknown_rule(self):
        result = analyze_alert(
            base_alert("99999", "windows_eventchannel")
        )

        self.assertEqual(result["processing_status"], "unsupported")
        self.assertEqual(
            result["scope"]["reason_code"],
            "RULE_NOT_IN_EVALUATED_SCOPE",
        )

    def test_decoder_mismatch(self):
        result = analyze_alert(
            base_alert("31101", "windows_eventchannel")
        )

        self.assertEqual(result["processing_status"], "unsupported")
        self.assertEqual(
            result["scope"]["reason_code"],
            "DECODER_MISMATCH",
        )

    def test_invalid_input(self):
        result = analyze_alert({"id": "incomplete"})

        self.assertEqual(result["processing_status"], "invalid_input")
        self.assertTrue(result["errors"])
        self.assertNotIn("normalized", result)
        self.assertNotIn("verdict", result)

    def test_non_dictionary_input(self):
        result = analyze_alert(["not", "an", "alert"])

        self.assertEqual(result["processing_status"], "invalid_input")

    def test_batch_continues_after_invalid_record(self):
        results = analyze_batch([
            base_alert(),
            {"id": "incomplete"},
            base_alert("99999", "windows_eventchannel"),
        ])

        self.assertEqual(len(results), 3)
        self.assertEqual(
            [result["processing_status"] for result in results],
            ["analyzed", "invalid_input", "unsupported"],
        )

    def test_batch_requires_list(self):
        with self.assertRaises(TypeError):
            analyze_batch({"id": "not-a-list"})

    def test_notify_rule(self):
        result = analyze_alert(
            base_alert("60204", "windows_eventchannel")
        )

        self.assertEqual(result["processing_status"], "analyzed")
        self.assertEqual(result["verdict"], "Notify")
        self.assertEqual(result["reason_code"], "AUTH_FAILURE_AGGREGATION")

    def test_unsupported_result_has_no_verdict(self):
        result = analyze_alert(
            base_alert("99999", "windows_eventchannel")
        )

        self.assertNotIn("verdict", result)
        self.assertNotIn("reason_code", result)

    @patch(
        "app.analyzer.retrieve_similar_alerts",
        return_value=[{"historical_alert_id": "history-001"}],
    )
    def test_similarity_does_not_change_triage_decision(self, mock_similarity):
        result = analyze_alert(base_alert())

        self.assertEqual(result["verdict"], "Needs Review")
        self.assertEqual(
            result["reason_code"],
            "WEB_REQUEST_REQUIRES_CONTEXT",
        )
        self.assertTrue(result["requires_analyst_review"])
        self.assertEqual(result["similarity_status"], "success")
        self.assertEqual(
            result["similar_alerts"],
            [{"historical_alert_id": "history-001"}],
        )
        mock_similarity.assert_called_once()

    @patch(
        "app.analyzer.retrieve_similar_alerts",
        side_effect=RuntimeError("simulated retrieval failure"),
    )
    def test_similarity_failure_preserves_triage_decision(self, mock_similarity):
        result = analyze_alert(
            base_alert("60204", "windows_eventchannel")
        )

        self.assertEqual(result["processing_status"], "analyzed")
        self.assertEqual(result["verdict"], "Notify")
        self.assertEqual(
            result["reason_code"],
            "AUTH_FAILURE_AGGREGATION",
        )
        self.assertTrue(result["requires_analyst_review"])
        self.assertEqual(result["similarity_status"], "unavailable")
        self.assertEqual(result["similar_alerts"], [])
        self.assertIn("RuntimeError", result["similarity_error"])
        mock_similarity.assert_called_once()

    def test_same_alert_has_identical_decision_with_or_without_similarity(self):
        alert = base_alert()

        with patch(
            "app.analyzer.retrieve_similar_alerts",
            return_value=[{"historical_alert_id": "history-001"}],
        ):
            success_result = analyze_alert(alert)

        with patch(
            "app.analyzer.retrieve_similar_alerts",
            side_effect=FileNotFoundError("dataset missing"),
        ):
            failure_result = analyze_alert(alert)

        decision_fields = [
            "processing_status",
            "verdict",
            "reason_code",
            "decision_reason",
            "detection_metadata",
            "evidence",
            "limitations",
            "requires_analyst_review",
        ]

        for field in decision_fields:
            with self.subTest(field=field):
                self.assertEqual(
                    success_result[field],
                    failure_result[field],
                )

        self.assertEqual(success_result["similarity_status"], "success")
        self.assertEqual(failure_result["similarity_status"], "unavailable")

    @patch("app.analyzer.retrieve_similar_alerts")
    def test_invalid_and_unsupported_alerts_skip_similarity(self, mock_similarity):
        invalid_result = analyze_alert({"id": "incomplete"})
        unsupported_result = analyze_alert(
            base_alert("99999", "windows_eventchannel")
        )

        self.assertEqual(invalid_result["processing_status"], "invalid_input")
        self.assertEqual(unsupported_result["processing_status"], "unsupported")
        mock_similarity.assert_not_called()

    @patch(
        "app.analyzer.evaluate_alert",
        side_effect=RuntimeError("decision engine failure"),
    )
    @patch("app.analyzer.retrieve_similar_alerts")
    def test_decision_engine_failure_is_not_swallowed(
        self,
        mock_similarity,
        mock_decision,
    ):
        with self.assertRaisesRegex(RuntimeError, "decision engine failure"):
            analyze_alert(base_alert())

        mock_decision.assert_called_once()
        mock_similarity.assert_not_called()


if __name__ == "__main__":
    unittest.main()

