
import unittest

from app.decision_engine import evaluate_alert


def normalized_alert(rule_id, data=None, frequency=None, previous_output=None):
    return {
        "alert_id": "test-alert",
        "rule": {
            "id": rule_id,
            "level": 5,
            "description": f"Test rule {rule_id}",
            "frequency": frequency,
        },
        "decoder": {"name": "test-decoder"},
        "data": data or {},
        "previous_output": previous_output,
    }


class DecisionEngineTests(unittest.TestCase):

    def test_all_evaluated_rules_have_expected_verdicts(self):
        expected = {
            "31101": "Needs Review",
            "31151": "Notify",
            "31516": "Notify",
            "60109": "Needs Review",
            "60110": "Needs Review",
            "60111": "Needs Review",
            "60122": "Needs Review",
            "60160": "Needs Review",
            "60170": "Needs Review",
            "60204": "Notify",
            "60602": "Needs Review",
        }

        for rule_id, expected_verdict in expected.items():
            with self.subTest(rule_id=rule_id):
                result = evaluate_alert(normalized_alert(rule_id))
                self.assertEqual(result["processing_status"], "analyzed")
                self.assertEqual(result["verdict"], expected_verdict)
                self.assertTrue(result["reason_code"])
                self.assertTrue(result["decision_reason"])
                self.assertIsInstance(result["evidence"], list)
                self.assertIsInstance(result["limitations"], list)
                self.assertTrue(result["requires_analyst_review"])

    def test_unknown_rule_raises_value_error(self):
        with self.assertRaises(ValueError):
            evaluate_alert(normalized_alert("99999"))

    def test_non_dictionary_input_raises_type_error(self):
        with self.assertRaises(TypeError):
            evaluate_alert([])

    def test_missing_rule_raises_value_error(self):
        with self.assertRaises(ValueError):
            evaluate_alert({"data": {}})

    def test_missing_windows_fields_do_not_create_evidence(self):
        result = evaluate_alert(normalized_alert("60122"))

        evidence_fields = {
            item["field"] for item in result["evidence"]
        }

        self.assertNotIn("rule.id", evidence_fields)
        self.assertNotIn("rule.description", evidence_fields)
        self.assertNotIn("data.win.eventdata.ipAddress", evidence_fields)
        self.assertNotIn("data.win.eventdata.targetUserName", evidence_fields)

        self.assertEqual(
            result["detection_metadata"]["rule_id"],
            "60122",
        )

    def test_logon_failure_evidence_uses_nested_fields(self):
        data = {
            "win": {
                "system": {
                    "eventID": "4625",
                    "severityValue": "AUDIT_FAILURE",
                },
                "eventdata": {
                    "targetUserName": "Admin",
                    "ipAddress": "192.168.122.1",
                    "logonType": "3",
                    "subStatus": "0xc0000064",
                },
            }
        }

        result = evaluate_alert(normalized_alert("60122", data))
        evidence = {
            item["field"]: item["value"]
            for item in result["evidence"]
        }

        self.assertEqual(evidence["data.win.system.eventID"], "4625")
        self.assertEqual(
            evidence["data.win.eventdata.targetUserName"],
            "Admin",
        )
        self.assertEqual(
            evidence["data.win.eventdata.subStatus"],
            "0xc0000064",
        )

    def test_application_error_uses_application_fields(self):
        data = {
            "win": {
                "system": {
                    "providerName": "MyAppError",
                    "eventID": "1001",
                    "channel": "Application",
                    "severityValue": "ERROR",
                },
                "eventdata": {
                    "data": "Synthetic crash simulation",
                },
            }
        }

        result = evaluate_alert(normalized_alert("60602", data))
        evidence = {
            item["field"]: item["value"]
            for item in result["evidence"]
        }

        self.assertEqual(evidence["data.win.system.eventID"], "1001")
        self.assertEqual(evidence["data.win.system.channel"], "Application")
        self.assertEqual(
            evidence["data.win.eventdata.data"],
            "Synthetic crash simulation",
        )

    def test_frequency_is_configuration_metadata(self):
        result = evaluate_alert(
            normalized_alert("60204", frequency=8)
        )

        evidence = {
            item["field"]: item["value"]
            for item in result["evidence"]
        }

        self.assertEqual(evidence["rule.frequency"], 8)

    def test_previous_output_is_preserved_as_context(self):
        previous_output = '{"eventID":"4625"}\n{"eventID":"4625"}'

        result = evaluate_alert(
            normalized_alert(
                "60204",
                frequency=8,
                previous_output=previous_output,
            )
        )

        evidence = {
            item["field"]: item["value"]
            for item in result["evidence"]
        }

        self.assertEqual(
            evidence["previous_output"],
            previous_output,
        )

        self.assertTrue(
            any("threshold proof" in item for item in result["limitations"])
        )

    def test_detection_metadata_is_separate_from_event_evidence(self):
        result = evaluate_alert(
            normalized_alert(
                "60160",
                data={
                    "win": {
                        "system": {"eventID": "4728"},
                        "eventdata": {
                            "memberSid": "S-1-5-21-1000",
                            "targetSid": "S-1-5-21-513",
                            "targetUserName": "None",
                        },
                    }
                },
            )
        )

        self.assertEqual(
            result["detection_metadata"]["rule_id"],
            "60160",
        )

        self.assertNotIn(
            "rule.id",
            {item["field"] for item in result["evidence"]},
        )

        self.assertNotIn(
            "rule.description",
            {item["field"] for item in result["evidence"]},
        )

    def test_placeholder_value_is_preserved_and_classified(self):
        result = evaluate_alert(
            normalized_alert(
                "60160",
                data={
                    "win": {
                        "eventdata": {
                            "targetUserName": "None",
                        }
                    }
                },
            )
        )

        item = next(
            item for item in result["evidence"]
            if item["field"] == "data.win.eventdata.targetUserName"
        )

        self.assertEqual(item["value"], "None")
        self.assertEqual(item["quality"], "placeholder")

    def test_valid_group_name_is_available(self):
        result = evaluate_alert(
            normalized_alert(
                "60170",
                data={
                    "win": {
                        "eventdata": {
                            "targetUserName": "Users",
                        }
                    }
                },
            )
        )

        item = next(
            item for item in result["evidence"]
            if item["field"] == "data.win.eventdata.targetUserName"
        )

        self.assertEqual(item["quality"], "available")

    def test_missing_field_is_not_added_as_evidence(self):
        result = evaluate_alert(normalized_alert("60160"))

        self.assertNotIn(
            "data.win.eventdata.targetUserName",
            {item["field"] for item in result["evidence"]},
        )

    def test_string_zero_is_available(self):
        result = evaluate_alert(
            normalized_alert(
                "60122",
                data={
                    "win": {
                        "eventdata": {
                            "status": "0",
                        }
                    }
                },
            )
        )

        item = next(
            item for item in result["evidence"]
            if item["field"] == "data.win.eventdata.status"
        )

        self.assertEqual(item["quality"], "available")

    def test_previous_output_remains_raw_context(self):
        raw_output = '{"eventID":"4625"}\n{"eventID":"4625"}'

        result = evaluate_alert(
            normalized_alert(
                "60204",
                frequency=8,
                previous_output=raw_output,
            )
        )

        item = next(
            item for item in result["evidence"]
            if item["field"] == "previous_output"
        )

        self.assertEqual(item["value"], raw_output)
        self.assertEqual(item["quality"], "available")


if __name__ == "__main__":
    unittest.main()

