"""Tests for runtime feature adapter normalization."""

import unittest

from app.feature_adapter import (
    _normalize_numeric_category,
    adapt_normalized_alert,
)


def make_alert(event_id=4625, http_status=None):
    data = {
        "win": {
            "system": {
                "eventID": event_id,
            },
        },
    }

    if http_status is not None:
        data["id"] = http_status

    return {
        "alert_id": "adapter-test",
        "rule": {
            "id": "60122",
            "level": 5,
            "description": "Windows logon failure event.",
            "firedtimes": 1,
            "mitre": None,
        },
        "decoder": {
            "name": "windows_eventchannel",
        },
        "data": data,
    }


class NumericCategoryNormalizationTests(unittest.TestCase):

    def test_integer_matches_historical_float_category(self):
        self.assertEqual(
            _normalize_numeric_category(4625),
            "4625.0",
        )

    def test_numeric_string_matches_historical_float_category(self):
        self.assertEqual(
            _normalize_numeric_category("4625"),
            "4625.0",
        )

    def test_float_string_is_preserved_in_historical_format(self):
        self.assertEqual(
            _normalize_numeric_category("4625.0"),
            "4625.0",
        )

    def test_non_numeric_string_is_preserved(self):
        self.assertEqual(
            _normalize_numeric_category("custom-event"),
            "custom-event",
        )

    def test_empty_and_non_finite_values_are_missing(self):
        for value in (None, "", "   ", float("nan"), float("inf")):
            with self.subTest(value=value):
                self.assertIsNone(
                    _normalize_numeric_category(value)
                )


class AdaptNormalizedAlertTests(unittest.TestCase):

    def test_windows_event_id_matches_historical_category(self):
        feature_input, quality = adapt_normalized_alert(
            make_alert(event_id=4625)
        )

        self.assertEqual(
            feature_input["win_event_id"],
            "4625.0",
        )
        self.assertTrue(quality["win_event_id"])

    def test_http_status_matches_historical_category(self):
        feature_input, quality = adapt_normalized_alert(
            make_alert(event_id=None, http_status=404)
        )

        self.assertEqual(
            feature_input["http_status"],
            "404.0",
        )
        self.assertTrue(quality["http_status"])

    def test_missing_http_status_remains_missing(self):
        feature_input, quality = adapt_normalized_alert(
            make_alert(event_id=4625)
        )

        self.assertIsNone(feature_input["http_status"])
        self.assertFalse(quality["http_status"])
        self.assertIn("http_status", quality["missing_fields"])

    def test_string_event_id_matches_historical_category(self):
        feature_input, _ = adapt_normalized_alert(
            make_alert(event_id="4625")
        )

        self.assertEqual(
            feature_input["win_event_id"],
            "4625.0",
        )


if __name__ == "__main__":
    unittest.main()
