
import unittest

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


if __name__ == "__main__":
    unittest.main()

