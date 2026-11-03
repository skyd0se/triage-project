import unittest

from app.normalization import (
    AlertValidationError,
    normalize_alert,
    validate_input,
    analyze_batch_input,
)


def base_alert():
    return {
        "timestamp": "2026-10-10T02:05:44.045+0000",
        "rule": {
            "id": "31101",
            "level": 5,
            "description": "Web server 400 error code.",
            "firedtimes": 1,
        },
        "agent": {"id": "001", "name": "WIN-ENDPOINT", "ip": "192.0.2.10"},
        "manager": {"name": "wazuhmanager"},
        "id": "1791597944.0",
        "decoder": {"parent": "web-accesslog-iis-default",
                    "name": "web-accesslog-iis-default"},
        "data": {
            "action": "GET",
            "srcip": "192.0.2.1",
            "id": "404",
            "url": "/robots.txt",
            "user_agent": "python-requests/2.34.2",
        },
        "location": "C:\\\\inetpub\\\\logs\\\\LogFiles\\\\W3SVC1\\\\u_ex.log",
    }


class ValidateInputTests(unittest.TestCase):
    def test_valid_iis_alert(self):
        self.assertEqual(validate_input(base_alert()), [])

    def test_optional_fields_can_be_missing(self):
        alert = base_alert()
        alert.pop("data")
        alert.pop("full_log", None)
        alert["agent"].pop("ip")
        self.assertEqual(validate_input(alert), [])

    def test_missing_required_id_is_invalid(self):
        alert = base_alert()
        alert.pop("id")
        self.assertTrue(any("id" in e for e in validate_input(alert)))

    def test_boolean_is_not_integer_for_rule_level(self):
        alert = base_alert()
        alert["rule"]["level"] = True
        self.assertTrue(any("rule.level" in e for e in validate_input(alert)))

    def test_invalid_timestamp_is_rejected(self):
        alert = base_alert()
        alert["timestamp"] = "not-a-timestamp"
        self.assertTrue(any("timestamp" in e for e in validate_input(alert)))

    def test_data_must_be_object_when_present(self):
        alert = base_alert()
        alert["data"] = "unexpected"
        self.assertTrue(any("data" in e for e in validate_input(alert)))


class NormalizeAlertTests(unittest.TestCase):
    def test_normalizes_iis_and_preserves_raw_payload(self):
        alert = base_alert()
        normalized = normalize_alert(alert)

        self.assertEqual(normalized["alert_id"], "1791597944.0")
        self.assertEqual(normalized["rule"]["id"], "31101")
        self.assertEqual(normalized["decoder"]["name"],
                         "web-accesslog-iis-default")
        self.assertEqual(normalized["data"]["url"], "/robots.txt")
        self.assertEqual(normalized["raw_payload"], alert)

    def test_normalizes_windows_alert_without_full_log(self):
        alert = base_alert()
        alert["rule"]["id"] = "60122"
        alert["decoder"] = {"name": "windows_eventchannel"}
        alert["data"] = {
            "win": {
                "system": {"eventID": "4625"},
                "eventdata": {"ipAddress": "192.0.2.5", "logonType": "3"},
            }
        }
        alert["rule"]["mitre"] = {
            "id": ["T1110"], "tactic": ["Credential Access"],
            "technique": ["Brute Force"],
        }

        normalized = normalize_alert(alert)
        self.assertEqual(
            normalized["data"]["win"]["system"]["eventID"], "4625"
        )
        self.assertEqual(normalized["rule"]["mitre"]["id"], ["T1110"])
        self.assertIsNone(normalized["full_log"])

    def test_missing_agent_ip_becomes_none(self):
        alert = base_alert()
        alert["agent"].pop("ip")
        normalized = normalize_alert(alert)
        self.assertIsNone(normalized["agent"]["ip"])

    def test_invalid_alert_raises_validation_error(self):
        with self.assertRaises(AlertValidationError):
            normalize_alert({"id": "bad"})

    def test_batch_keeps_processing_after_invalid_record(self):
        results = analyze_batch_input([base_alert(), {"id": "bad"}])
        self.assertEqual(results[0]["status"], "valid")
        self.assertEqual(results[1]["status"], "invalid_input")
    def test_batch_input_requires_list(self):
        with self.assertRaises(TypeError):
            analyze_batch_input({"id": "not-a-list"})


if __name__ == "__main__":
    unittest.main()
