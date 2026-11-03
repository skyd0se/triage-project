import unittest

from app.scope import SUPPORTED_RULE_DECODERS, detect_scope


class DetectScopeTests(unittest.TestCase):
    def make_alert(self, rule_id="31101",
                   decoder_name="web-accesslog-iis-default"):
        return {
            "rule": {"id": rule_id},
            "decoder": {"name": decoder_name},
        }

    def test_all_configured_rules_have_supported_decoder(self):
        for rule_id, decoder_name in SUPPORTED_RULE_DECODERS.items():
            with self.subTest(rule_id=rule_id):
                result = detect_scope(self.make_alert(rule_id, decoder_name))
                self.assertEqual(result["scope_status"], "supported")
                self.assertEqual(
                    result["reason_code"], "RULE_AND_DECODER_SUPPORTED"
                )

    def test_unknown_rule_is_unsupported(self):
        result = detect_scope(
            self.make_alert("99999", "windows_eventchannel")
        )
        self.assertEqual(result["scope_status"], "unsupported")
        self.assertEqual(
            result["reason_code"], "RULE_NOT_IN_EVALUATED_SCOPE"
        )
        self.assertIsNone(result["expected_decoder"])

    def test_known_rule_with_wrong_decoder_is_unsupported(self):
        result = detect_scope(
            self.make_alert("31101", "windows_eventchannel")
        )
        self.assertEqual(result["scope_status"], "unsupported")
        self.assertEqual(result["reason_code"], "DECODER_MISMATCH")
        self.assertEqual(
            result["expected_decoder"], "web-accesslog-iis-default"
        )

    def test_rule_id_whitespace_is_normalized_for_lookup(self):
        result = detect_scope(
            self.make_alert(" 31101 ", "web-accesslog-iis-default")
        )
        self.assertEqual(result["scope_status"], "supported")
        self.assertEqual(result["rule_id"], "31101")

    def test_non_dictionary_input_raises_type_error(self):
        with self.assertRaises(TypeError):
            detect_scope([])

    def test_missing_rule_or_decoder_raises_value_error(self):
        with self.assertRaises(ValueError):
            detect_scope({"rule": {"id": "31101"}})

    def test_empty_rule_id_raises_value_error(self):
        with self.assertRaises(ValueError):
            detect_scope(self.make_alert(" ", "web-accesslog-iis-default"))

    def test_empty_decoder_raises_value_error(self):
        with self.assertRaises(ValueError):
            detect_scope(self.make_alert("31101", " "))


if __name__ == "__main__":
    unittest.main()
