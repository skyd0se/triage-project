
import unittest

from app.decision_engine import evaluate_alert


_DEFAULT = object()


def iis_line(
    request_id="probe",
    status=404,
    client_ip="192.168.122.197",
    server_ip="192.168.122.197",
    method="GET",
):
    return (
        f"2026-11-08 23:09:01 {server_ip} {method} "
        f"/{request_id} - 80 - {client_ip} "
        "curl/7.79.1 - "
        f"{status} 0 2 0"
    )


def normalized_alert(
    rule_id,
    data=None,
    frequency=None,
    previous_output=_DEFAULT,
    full_log=_DEFAULT,
):
    if rule_id == "31516" and data is None:
        data = {"url": "/.htaccess"}

    if rule_id == "31151":
        if data is None:
            data = {"id": "404"}

        if previous_output is _DEFAULT:
            previous_output = "\n".join([
                iis_line("previous-1"),
                iis_line("previous-2"),
            ])

        if full_log is _DEFAULT:
            full_log = iis_line("latest")
    else:
        if previous_output is _DEFAULT:
            previous_output = None

        if full_log is _DEFAULT:
            full_log = None

    return {
        "alert_id": "test-alert",
        "rule": {
            "id": rule_id,
            "level": 5,
            "description": f"Test rule {rule_id}",
            "frequency": frequency,
        },
        "agent": {
            "id": "001",
            "name": "WIN-ENDPOINT",
            "ip": "192.168.122.197",
        },
        "decoder": {"name": "test-decoder"},
        "data": data or {},
        "full_log": full_log,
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

    # Rule 31151 evidence-gated evaluation tests.

    def test_rule_31151_valid_primary_evidence_returns_notify(self):
        result = evaluate_alert(normalized_alert("31151"))

        self.assertEqual(result["verdict"], "Notify")
        self.assertEqual(
            result["reason_code"],
            "WEB_ERROR_BURST_EVIDENCE_VALIDATED",
        )

        validation = next(
            item["value"]
            for item in result["evidence"]
            if item["field"] == "rule_31151_validation"
        )

        self.assertTrue(validation["latest_payload_parsed"])
        self.assertTrue(validation["latest_status_is_4xx"])
        self.assertTrue(validation["decoded_status_parsed"])
        self.assertTrue(validation["decoded_status_matches_latest"])
        self.assertEqual(validation["previous_output_entries_parsed"], 2)
        self.assertEqual(validation["previous_output_entries_total"], 2)
        self.assertTrue(validation["previous_output_present"])
        self.assertTrue(validation["previous_output_all_parsed"])
        self.assertTrue(validation["previous_output_all_4xx"])
        self.assertEqual(validation["issues"], [])

    def test_rule_31151_missing_full_log_returns_needs_review(self):
        result = evaluate_alert(
            normalized_alert("31151", full_log=None)
        )

        self.assertEqual(result["verdict"], "Needs Review")

    def test_rule_31151_malformed_full_log_returns_needs_review(self):
        result = evaluate_alert(
            normalized_alert(
                "31151",
                full_log="this is not a valid IIS log line",
            )
        )

        self.assertEqual(result["verdict"], "Needs Review")

    def test_rule_31151_missing_http_status_returns_needs_review(self):
        result = evaluate_alert(
            normalized_alert("31151", data={})
        )

        self.assertEqual(result["verdict"], "Needs Review")

    def test_rule_31151_placeholder_http_status_returns_needs_review(self):
        result = evaluate_alert(
            normalized_alert("31151", data={"id": "-"})
        )

        self.assertEqual(result["verdict"], "Needs Review")

        status_evidence = next(
            item for item in result["evidence"]
            if item["field"] == "data.id"
        )

        self.assertEqual(status_evidence["quality"], "placeholder")

    def test_rule_31151_non_4xx_latest_status_returns_needs_review(self):
        result = evaluate_alert(
            normalized_alert(
                "31151",
                data={"id": "200"},
                full_log=iis_line("latest", status=200),
            )
        )

        self.assertEqual(result["verdict"], "Needs Review")

    def test_rule_31151_status_mismatch_returns_needs_review(self):
        result = evaluate_alert(
            normalized_alert(
                "31151",
                data={"id": "403"},
                full_log=iis_line("latest", status=404),
            )
        )

        self.assertEqual(result["verdict"], "Needs Review")

        validation = next(
            item["value"]
            for item in result["evidence"]
            if item["field"] == "rule_31151_validation"
        )

        self.assertTrue(
            any("does not match" in issue for issue in validation["issues"])
        )

    def test_rule_31151_missing_previous_output_returns_needs_review(self):
        result = evaluate_alert(
            normalized_alert("31151", previous_output=None)
        )

        self.assertEqual(result["verdict"], "Needs Review")

    def test_rule_31151_empty_previous_output_returns_needs_review(self):
        result = evaluate_alert(
            normalized_alert("31151", previous_output="   \n")
        )

        self.assertEqual(result["verdict"], "Needs Review")

    def test_rule_31151_malformed_previous_line_returns_needs_review(self):
        previous_output = "\n".join([
            iis_line("previous-valid"),
            "malformed IIS row",
        ])

        result = evaluate_alert(
            normalized_alert(
                "31151",
                previous_output=previous_output,
            )
        )

        self.assertEqual(result["verdict"], "Needs Review")

    def test_rule_31151_non_4xx_previous_status_returns_needs_review(self):
        result = evaluate_alert(
            normalized_alert(
                "31151",
                previous_output=iis_line("previous", status=200),
            )
        )

        self.assertEqual(result["verdict"], "Needs Review")

    def test_rule_31151_missing_srcip_does_not_block_notify(self):
        result = evaluate_alert(
            normalized_alert(
                "31151",
                data={"id": "404"},
            )
        )

        self.assertEqual(result["verdict"], "Notify")

        ip_context = next(
            item["value"]
            for item in result["evidence"]
            if item["field"] == "source_ip_correlation"
        )

        self.assertIsNone(
            ip_context["data_srcip_matches_latest_c_ip"]
        )

    def test_rule_31151_srcip_mismatch_is_secondary_only(self):
        result = evaluate_alert(
            normalized_alert(
                "31151",
                data={
                    "id": "404",
                    "srcip": "10.0.0.9",
                },
            )
        )

        self.assertEqual(result["verdict"], "Notify")

        ip_context = next(
            item["value"]
            for item in result["evidence"]
            if item["field"] == "source_ip_correlation"
        )

        self.assertFalse(
            ip_context["data_srcip_matches_latest_c_ip"]
        )
        self.assertTrue(ip_context["anomalies"])

    def test_rule_31151_client_ip_variation_does_not_block_notify(self):
        previous_output = iis_line(
            "previous",
            client_ip="10.0.0.5",
        )

        result = evaluate_alert(
            normalized_alert(
                "31151",
                previous_output=previous_output,
            )
        )

        self.assertEqual(result["verdict"], "Notify")

        ip_context = next(
            item["value"]
            for item in result["evidence"]
            if item["field"] == "source_ip_correlation"
        )

        self.assertFalse(
            ip_context["client_ip_consistent_across_payloads"]
        )

    def test_rule_31151_user_agent_with_spaces_does_not_break_status_parse(self):
        line = (
            "2026-11-08 23:09:01 192.168.122.197 GET "
            "/latest - 80 - 192.168.122.197 "
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) "
            "Chrome/120.0 Safari/537.36 - 404 0 2 0"
        )

        result = evaluate_alert(
            normalized_alert(
                "31151",
                full_log=line,
            )
        )

        self.assertEqual(result["verdict"], "Notify")
    def test_rule_31151_http_status_boundaries(self):
        cases = [
            (399, "Needs Review"),
            (400, "Notify"),
            (499, "Notify"),
            (500, "Needs Review"),
            (599, "Needs Review"),
        ]

        for status, expected_verdict in cases:
            with self.subTest(status=status):
                previous_output = "\n".join([
                    iis_line("previous-1", status=status),
                    iis_line("previous-2", status=status),
                ])

                result = evaluate_alert(
                    normalized_alert(
                        "31151",
                        data={"id": str(status)},
                        full_log=iis_line("latest", status=status),
                        previous_output=previous_output,
                    )
                )

                self.assertEqual(
                    result["verdict"],
                    expected_verdict,
                )
    def test_rule_31151_http_status_evidence_is_not_duplicated(self):
        result = evaluate_alert(normalized_alert("31151"))

        status_evidence = [
            item
            for item in result["evidence"]
            if item["field"] == "data.id"
        ]

        self.assertEqual(len(status_evidence), 1)
        self.assertEqual(status_evidence[0]["value"], "404")
        self.assertEqual(status_evidence[0]["quality"], "available")
        self.assertEqual(
            status_evidence[0]["description"],
            "HTTP response status decoded by Wazuh.",
        )

    def test_rule_31151_accepts_mixed_4xx_statuses(self):
        alert = normalized_alert(
            "31151",
            previous_output="\n".join([
                iis_line("previous-1", status=403),
                iis_line("previous-2", status=404),
            ]),
            full_log=iis_line("latest", status=404),
        )

        result = evaluate_alert(alert)

        self.assertEqual(result["verdict"], "Notify")
        self.assertEqual(
            result["reason_code"],
            "WEB_ERROR_BURST_EVIDENCE_VALIDATED",
        )

    def test_rule_31151_rejects_non_4xx_previous_status(self):
        alert = normalized_alert(
            "31151",
            previous_output="\n".join([
                iis_line("previous-1", status=404),
                iis_line("previous-2", status=500),
            ]),
            full_log=iis_line("latest", status=404),
        )

        result = evaluate_alert(alert)

        self.assertEqual(result["verdict"], "Needs Review")
        self.assertEqual(
            result["reason_code"],
            "WEB_ERROR_BURST_EVIDENCE_REQUIRES_REVIEW",
        )

    def test_rule_31151_accepts_single_previous_output_line(self):
        alert = normalized_alert(
            "31151",
            previous_output=iis_line("previous-1", status=404),
            full_log=iis_line("latest", status=404),
        )

        result = evaluate_alert(alert)

        self.assertEqual(result["verdict"], "Notify")
        self.assertEqual(
            result["reason_code"],
            "WEB_ERROR_BURST_EVIDENCE_VALIDATED",
        )

    def test_rule_31151_accepts_more_than_eleven_previous_lines(self):
        alert = normalized_alert(
            "31151",
            previous_output="\n".join([
                iis_line(f"previous-{index}", status=404)
                for index in range(15)
            ]),
            full_log=iis_line("latest", status=404),
        )

        result = evaluate_alert(alert)

        self.assertEqual(result["verdict"], "Notify")
        self.assertEqual(
            result["reason_code"],
            "WEB_ERROR_BURST_EVIDENCE_VALIDATED",
        )
    def test_rule_31151_parses_user_agent_and_referer_with_spaces(self):
        line = (
            "2026-11-08 23:09:01 "
            "192.168.122.197 GET /probe - 80 - "
            "192.168.122.197 "
            '"Mozilla/5.0 (Windows NT 10.0; Win64; x64)" '
            '"https://example.com/search page" '
            "404 0 2 0"
        )

        result = evaluate_alert(
            normalized_alert(
                "31151",
                data={"id": "404"},
                full_log=line,
                previous_output=line,
            )
        )

        self.assertEqual(result["verdict"], "Notify")

        parsed = next(
            item["value"]
            for item in result["evidence"]
            if item["field"] == "parsed_previous_output"
        )

        self.assertEqual(len(parsed), 1)
        self.assertEqual(parsed[0]["status"], 404)
        self.assertEqual(parsed[0]["client_ip"], "192.168.122.197")
        self.assertEqual(parsed[0]["server_ip"], "192.168.122.197")
        self.assertEqual(parsed[0]["method"], "GET")
        self.assertEqual(parsed[0]["url"], "/probe")

    def test_rule_31151_rejects_invalid_server_port(self):
        line = iis_line().replace(
            " 80 - ",
            " invalid-port - ",
            1,
        )

        result = evaluate_alert(
            normalized_alert(
                "31151",
                full_log=line,
            )
        )

        self.assertEqual(result["verdict"], "Needs Review")

    def test_rule_31151_rejects_invalid_trailing_status_fields(self):
        line = iis_line().rsplit(" ", 4)[0] + " 404 invalid 2 0"

        result = evaluate_alert(
            normalized_alert(
                "31151",
                full_log=line,
            )
        )

        self.assertEqual(result["verdict"], "Needs Review")

    def test_rule_31151_rejects_missing_client_ip_field(self):
        line = (
            "2026-11-08 23:09:01 "
            "192.168.122.197 GET /latest - 80 - "
            "curl/7.79.1 - 404 0 2 0"
        )

        result = evaluate_alert(
            normalized_alert(
                "31151",
                full_log=line,
            )
        )

        self.assertEqual(result["verdict"], "Needs Review")

    def test_rule_31151_missing_method_does_not_block_notify(self):
        line = (
            "2026-11-08 23:09:01 "
            "192.168.122.197 - /probe - 80 - "
            "192.168.122.197 curl/7.79.1 - 404 0 2 0"
        )

        result = evaluate_alert(
            normalized_alert(
                "31151",
                data={"id": "404"},
                full_log=line,
                previous_output=line,
            )
        )

        self.assertEqual(result["verdict"], "Notify")

        parsed = next(
            item["value"]
            for item in result["evidence"]
            if item["field"] == "parsed_previous_output"
        )

        self.assertEqual(len(parsed), 1)
        self.assertIsNone(parsed[0]["method"])
        self.assertEqual(parsed[0]["url"], "/probe")
        self.assertEqual(parsed[0]["status"], 404)

    def test_rule_31151_missing_uri_does_not_block_notify(self):
        line = (
            "2026-11-08 23:09:01 "
            "192.168.122.197 GET - - 80 - "
            "192.168.122.197 curl/7.79.1 - 404 0 2 0"
        )

        result = evaluate_alert(
            normalized_alert(
                "31151",
                data={"id": "404"},
                full_log=line,
                previous_output=line,
            )
        )

        self.assertEqual(result["verdict"], "Notify")

        parsed = next(
            item["value"]
            for item in result["evidence"]
            if item["field"] == "parsed_previous_output"
        )

        self.assertEqual(len(parsed), 1)
        self.assertEqual(parsed[0]["method"], "GET")
        self.assertIsNone(parsed[0]["url"])
        self.assertEqual(parsed[0]["status"], 404)

    def test_rule_31516_matching_url_patterns_return_notify(self):
        matching_urls = [
            "/backup/config.swp",
            "/backup/database.bak",
            "/.htaccess",
            "/server-status",
            "/.ssh/id_rsa",
            "/.history",
            "/wallet.dat",
        ]

        for url in matching_urls:
            with self.subTest(url=url):
                result = evaluate_alert(
                    normalized_alert("31516", data={"url": url})
                )

                self.assertEqual(result["verdict"], "Notify")
                self.assertEqual(
                    result["reason_code"],
                    "SENSITIVE_URL_ACCESS_DETECTED",
                )

    def test_rule_31516_missing_url_returns_needs_review(self):
        result = evaluate_alert(
            normalized_alert("31516", data={})
        )

        self.assertEqual(result["verdict"], "Needs Review")

    def test_rule_31516_empty_url_returns_needs_review(self):
        for url in ["", "   "]:
            with self.subTest(url=repr(url)):
                result = evaluate_alert(
                    normalized_alert("31516", data={"url": url})
                )

                self.assertEqual(result["verdict"], "Needs Review")

    def test_rule_31516_placeholder_url_returns_needs_review(self):
        for url in ["-", "none", "null", "unknown", "n/a", "na"]:
            with self.subTest(url=url):
                result = evaluate_alert(
                    normalized_alert("31516", data={"url": url})
                )

                self.assertEqual(result["verdict"], "Needs Review")

    def test_rule_31516_non_string_url_returns_needs_review(self):
        result = evaluate_alert(
            normalized_alert("31516", data={"url": 123})
        )

        self.assertEqual(result["verdict"], "Needs Review")

    def test_rule_31516_non_matching_url_returns_needs_review(self):
        result = evaluate_alert(
            normalized_alert(
                "31516",
                data={"url": "/index.php"},
            )
        )

        self.assertEqual(result["verdict"], "Needs Review")

    def test_rule_31516_supporting_evidence_does_not_block_notify(self):
        result = evaluate_alert(
            normalized_alert(
                "31516",
                data={"url": "/.htaccess"},
            )
        )

        self.assertEqual(result["verdict"], "Notify")

    def test_rule_31516_query_string_does_not_match_file_suffix(self):
        urls = [
            "/backup/config.swp?download=1",
            "/backup/config.bak?download=1",
        ]

        for url in urls:
            with self.subTest(url=url):
                result = evaluate_alert(
                    normalized_alert("31516", data={"url": url})
                )

                self.assertEqual(result["verdict"], "Needs Review")

    def test_rule_31516_path_pattern_matches_with_query_string(self):
        result = evaluate_alert(
            normalized_alert(
                "31516",
                data={"url": "/admin/.htaccess?download=1"},
            )
        )

        self.assertEqual(result["verdict"], "Notify")

    def test_rule_31516_validation_evidence_is_recorded(self):
        result = evaluate_alert(
            normalized_alert(
                "31516",
                data={"url": "/.ssh/id_rsa"},
            )
        )

        validation = next(
            item
            for item in result["evidence"]
            if item["field"] == "rule_31516_validation"
        )

        self.assertEqual(validation["quality"], "available")
        self.assertTrue(
            validation["value"]["sensitive_url_pattern_matched"]
        )
        self.assertTrue(validation["value"]["url_available"])

    def test_rule_31516_mismatch_does_not_produce_false_positive(self):
        result = evaluate_alert(
            normalized_alert(
                "31516",
                data={"url": "/index.php"},
            )
        )

        self.assertEqual(result["verdict"], "Needs Review")
        self.assertNotEqual(result["verdict"], "FP")


    def test_rule_60109_supported_event_ids_require_review(self):
        for event_id in ("624", "626", "4720", "4722"):
            with self.subTest(event_id=event_id):
                result = evaluate_alert(
                    normalized_alert(
                        "60109",
                        data={
                            "win": {
                                "system": {"eventID": event_id},
                                "eventdata": {
                                    "targetUserName": "test-account",
                                    "targetSid": "S-1-5-21-1000",
                                    "subjectUserName": "Administrator",
                                },
                            }
                        },
                    )
                )

                self.assertEqual(result["verdict"], "Needs Review")
                self.assertEqual(
                    result["reason_code"],
                    "ACCOUNT_CHANGE_AUTHORIZATION_UNVERIFIED",
                )

                validation = next(
                    item["value"]
                    for item in result["evidence"]
                    if item["field"] == "rule_60109_validation"
                )

                self.assertTrue(validation["event_id_supported"])
                self.assertTrue(validation["target_account_available"])
                self.assertFalse(validation["authorization_verified"])

    def test_rule_60109_unsupported_event_id_requires_review(self):
        result = evaluate_alert(
            normalized_alert(
                "60109",
                data={
                    "win": {
                        "system": {"eventID": "4624"},
                        "eventdata": {
                            "targetUserName": "test-account",
                        },
                    }
                },
            )
        )

        self.assertEqual(result["verdict"], "Needs Review")
        self.assertEqual(
            result["reason_code"],
            "ACCOUNT_CHANGE_EVIDENCE_INCOMPLETE",
        )

    def test_rule_60109_missing_target_account_requires_review(self):
        result = evaluate_alert(
            normalized_alert(
                "60109",
                data={
                    "win": {
                        "system": {"eventID": "4720"},
                        "eventdata": {},
                    }
                },
            )
        )

        self.assertEqual(result["verdict"], "Needs Review")
        self.assertEqual(
            result["reason_code"],
            "ACCOUNT_CHANGE_EVIDENCE_INCOMPLETE",
        )

    def test_rule_60109_placeholder_target_account_requires_review(self):
        result = evaluate_alert(
            normalized_alert(
                "60109",
                data={
                    "win": {
                        "system": {"eventID": "4722"},
                        "eventdata": {
                            "targetUserName": "None",
                        },
                    }
                },
            )
        )

        self.assertEqual(result["verdict"], "Needs Review")

        validation = next(
            item["value"]
            for item in result["evidence"]
            if item["field"] == "rule_60109_validation"
        )

        self.assertEqual(
            validation["target_account_quality"],
            "placeholder",
        )
        self.assertFalse(validation["target_account_available"])

    def test_rule_60109_missing_actor_does_not_invalidate_event(self):
        result = evaluate_alert(
            normalized_alert(
                "60109",
                data={
                    "win": {
                        "system": {"eventID": "4720"},
                        "eventdata": {
                            "targetUserName": "test-account",
                        },
                    }
                },
            )
        )

        self.assertEqual(
            result["reason_code"],
            "ACCOUNT_CHANGE_AUTHORIZATION_UNVERIFIED",
        )

        validation = next(
            item["value"]
            for item in result["evidence"]
            if item["field"] == "rule_60109_validation"
        )

        self.assertTrue(validation["target_account_available"])
        self.assertEqual(validation["issues"], [])


    def test_rule_60110_supported_event_ids_require_review(self):
        event_cases = {
            "628": {"targetAccountName": "test-account"},
            "642": {"targetAccountName": "test-account"},
            "685": {
                "oldAccountName": "old-account",
                "newAccountName": "new-account",
            },
            "4738": {"targetUserName": "test-account"},
            "4781": {
                "oldTargetUserName": "old-account",
                "newTargetUserName": "new-account",
            },
        }

        for event_id, eventdata in event_cases.items():
            with self.subTest(event_id=event_id):
                result = evaluate_alert(
                    normalized_alert(
                        "60110",
                        data={
                            "win": {
                                "system": {"eventID": event_id},
                                "eventdata": eventdata,
                            }
                        },
                    )
                )

                self.assertEqual(result["verdict"], "Needs Review")
                self.assertEqual(
                    result["reason_code"],
                    "ACCOUNT_MODIFICATION_AUTHORIZATION_UNVERIFIED",
                )

                validation = next(
                    item["value"]
                    for item in result["evidence"]
                    if item["field"] == "rule_60110_validation"
                )

                self.assertTrue(validation["event_id_supported"])
                self.assertTrue(validation["required_fields_available"])
                self.assertFalse(validation["authorization_verified"])

    def test_rule_60110_unsupported_event_id_requires_review(self):
        result = evaluate_alert(
            normalized_alert(
                "60110",
                data={
                    "win": {
                        "system": {"eventID": "4624"},
                        "eventdata": {
                            "targetUserName": "test-account",
                        },
                    }
                },
            )
        )

        self.assertEqual(result["verdict"], "Needs Review")
        self.assertEqual(
            result["reason_code"],
            "ACCOUNT_MODIFICATION_EVIDENCE_INCOMPLETE",
        )

    def test_rule_60110_missing_required_identity_requires_review(self):
        event_cases = {
            "628": {},
            "642": {},
            "685": {"oldAccountName": "old-account"},
            "4738": {},
            "4781": {"oldTargetUserName": "old-account"},
        }

        for event_id, eventdata in event_cases.items():
            with self.subTest(event_id=event_id):
                result = evaluate_alert(
                    normalized_alert(
                        "60110",
                        data={
                            "win": {
                                "system": {"eventID": event_id},
                                "eventdata": eventdata,
                            }
                        },
                    )
                )

                self.assertEqual(result["verdict"], "Needs Review")
                self.assertEqual(
                    result["reason_code"],
                    "ACCOUNT_MODIFICATION_EVIDENCE_INCOMPLETE",
                )

                validation = next(
                    item["value"]
                    for item in result["evidence"]
                    if item["field"] == "rule_60110_validation"
                )

                self.assertFalse(validation["required_fields_available"])

    def test_rule_60110_placeholder_target_username_requires_review(self):
        for placeholder in ("-", "None", "null", "unknown", "n/a", "na"):
            with self.subTest(placeholder=placeholder):
                result = evaluate_alert(
                    normalized_alert(
                        "60110",
                        data={
                            "win": {
                                "system": {"eventID": "4738"},
                                "eventdata": {
                                    "targetUserName": placeholder,
                                },
                            }
                        },
                    )
                )

                self.assertEqual(result["verdict"], "Needs Review")
                self.assertEqual(
                    result["reason_code"],
                    "ACCOUNT_MODIFICATION_EVIDENCE_INCOMPLETE",
                )

                validation = next(
                    item["value"]
                    for item in result["evidence"]
                    if item["field"] == "rule_60110_validation"
                )

                self.assertEqual(
                    validation["field_quality"]["targetUserName"],
                    "placeholder",
                )
                self.assertFalse(validation["required_fields_available"])
                target_username_evidence = next(
                    item
                    for item in result["evidence"]
                    if item["field"] == "data.win.eventdata.targetUserName"
                )

                self.assertEqual(
                    target_username_evidence["quality"],
                    "placeholder",
                )
                self.assertIn("interpretation", target_username_evidence)

    def test_rule_60110_missing_actor_does_not_invalidate_identity(self):
        result = evaluate_alert(
            normalized_alert(
                "60110",
                data={
                    "win": {
                        "system": {"eventID": "4738"},
                        "eventdata": {
                            "targetUserName": "test-account",
                        },
                    }
                },
            )
        )

        self.assertEqual(
            result["reason_code"],
            "ACCOUNT_MODIFICATION_AUTHORIZATION_UNVERIFIED",
        )

        validation = next(
            item["value"]
            for item in result["evidence"]
            if item["field"] == "rule_60110_validation"
        )

        self.assertTrue(validation["required_fields_available"])
        self.assertEqual(validation["issues"], [])


    def test_rule_60111_supported_event_ids_require_review(self):
        event_cases = {
            "629": {
                "targetAccountName": "test-account",
                "expected_field": "targetAccountName",
                "expected_type": "Legacy user account disabled",
            },
            "630": {
                "targetAccountName": "test-account",
                "expected_field": "targetAccountName",
                "expected_type": "Legacy user account deleted",
            },
            "4725": {
                "targetUserName": "test-account",
                "expected_field": "targetUserName",
                "expected_type": "User account disabled",
            },
            "4726": {
                "targetUserName": "test-account",
                "expected_field": "targetUserName",
                "expected_type": "User account deleted",
            },
        }

        for event_id, case in event_cases.items():
            with self.subTest(event_id=event_id):
                eventdata = {
                    key: value
                    for key, value in case.items()
                    if key not in {"expected_field", "expected_type"}
                }

                result = evaluate_alert(
                    normalized_alert(
                        "60111",
                        data={
                            "win": {
                                "system": {"eventID": event_id},
                                "eventdata": eventdata,
                            }
                        },
                    )
                )

                self.assertEqual(result["verdict"], "Needs Review")
                self.assertEqual(
                    result["reason_code"],
                    "ACCOUNT_DISABLEMENT_OR_DELETION_AUTHORIZATION_UNVERIFIED",
                )

                validation = next(
                    item["value"]
                    for item in result["evidence"]
                    if item["field"] == "rule_60111_validation"
                )

                self.assertTrue(validation["event_id_supported"])
                self.assertTrue(validation["target_account_available"])
                self.assertEqual(
                    validation["target_field"],
                    case["expected_field"],
                )
                self.assertEqual(
                    validation["event_type"],
                    case["expected_type"],
                )
                self.assertFalse(validation["authorization_verified"])

                target_evidence = next(
                    item
                    for item in result["evidence"]
                    if item["field"]
                    == f"data.win.eventdata.{case['expected_field']}"
                )
                self.assertEqual(target_evidence["quality"], "available")

    def test_rule_60111_unsupported_event_id_requires_review(self):
        result = evaluate_alert(
            normalized_alert(
                "60111",
                data={
                    "win": {
                        "system": {"eventID": "4624"},
                        "eventdata": {
                            "targetUserName": "test-account",
                        },
                    }
                },
            )
        )

        self.assertEqual(result["verdict"], "Needs Review")
        self.assertEqual(
            result["reason_code"],
            "ACCOUNT_DISABLEMENT_OR_DELETION_EVIDENCE_INCOMPLETE",
        )

        validation = next(
            item["value"]
            for item in result["evidence"]
            if item["field"] == "rule_60111_validation"
        )

        self.assertFalse(validation["event_id_supported"])
        self.assertFalse(validation["target_account_available"])

    def test_rule_60111_missing_required_target_requires_review(self):
        event_cases = {
            "629": {
                "targetUserName": "test-account",
            },
            "630": {},
            "4725": {
                "targetAccountName": "test-account",
            },
            "4726": {},
        }

        for event_id, eventdata in event_cases.items():
            with self.subTest(event_id=event_id):
                result = evaluate_alert(
                    normalized_alert(
                        "60111",
                        data={
                            "win": {
                                "system": {"eventID": event_id},
                                "eventdata": eventdata,
                            }
                        },
                    )
                )

                self.assertEqual(result["verdict"], "Needs Review")
                self.assertEqual(
                    result["reason_code"],
                    "ACCOUNT_DISABLEMENT_OR_DELETION_EVIDENCE_INCOMPLETE",
                )

                validation = next(
                    item["value"]
                    for item in result["evidence"]
                    if item["field"] == "rule_60111_validation"
                )

                self.assertTrue(validation["event_id_supported"])
                self.assertFalse(validation["target_account_available"])
                self.assertTrue(validation["issues"])

    def test_rule_60111_placeholder_target_requires_review(self):
        event_cases = {
            "629": "targetAccountName",
            "630": "targetAccountName",
            "4725": "targetUserName",
            "4726": "targetUserName",
        }

        for event_id, target_field in event_cases.items():
            for placeholder in ("-", "None", "null", "unknown", "n/a", "na"):
                with self.subTest(
                    event_id=event_id,
                    placeholder=placeholder,
                ):
                    result = evaluate_alert(
                        normalized_alert(
                            "60111",
                            data={
                                "win": {
                                    "system": {"eventID": event_id},
                                    "eventdata": {
                                        target_field: placeholder,
                                    },
                                }
                            },
                        )
                    )

                    self.assertEqual(result["verdict"], "Needs Review")
                    self.assertEqual(
                        result["reason_code"],
                        "ACCOUNT_DISABLEMENT_OR_DELETION_EVIDENCE_INCOMPLETE",
                    )

                    validation = next(
                        item["value"]
                        for item in result["evidence"]
                        if item["field"] == "rule_60111_validation"
                    )

                    self.assertFalse(validation["target_account_available"])
                    self.assertEqual(
                        validation["target_account_quality"],
                        "placeholder",
                    )

                    target_evidence = next(
                        item
                        for item in result["evidence"]
                        if item["field"]
                        == f"data.win.eventdata.{target_field}"
                    )

                    self.assertEqual(target_evidence["quality"], "placeholder")
                    self.assertIn("interpretation", target_evidence)

    def test_rule_60111_missing_actor_does_not_invalidate_target(self):
        event_cases = {
            "629": ("targetAccountName", "test-account"),
            "630": ("targetAccountName", "test-account"),
            "4725": ("targetUserName", "test-account"),
            "4726": ("targetUserName", "test-account"),
        }

        for event_id, (target_field, target_value) in event_cases.items():
            with self.subTest(event_id=event_id):
                result = evaluate_alert(
                    normalized_alert(
                        "60111",
                        data={
                            "win": {
                                "system": {"eventID": event_id},
                                "eventdata": {
                                    target_field: target_value,
                                },
                            }
                        },
                    )
                )

                self.assertEqual(
                    result["reason_code"],
                    "ACCOUNT_DISABLEMENT_OR_DELETION_AUTHORIZATION_UNVERIFIED",
                )

                validation = next(
                    item["value"]
                    for item in result["evidence"]
                    if item["field"] == "rule_60111_validation"
                )

                self.assertTrue(validation["target_account_available"])
                self.assertEqual(validation["issues"], [])
                self.assertFalse(validation["authorization_verified"])

    def test_rule_31516_literal_dot_patterns_reject_wildcard_substitution(self):
        urls = [
            "/backup/configXswp",
            "/backup/databaseXbak",
            "/Xhtaccess",
            "/Xssh",
            "/Xhistory",
        ]

        for url in urls:
            with self.subTest(url=url):
                result = evaluate_alert(
                    normalized_alert("31516", data={"url": url})
                )

                self.assertEqual(result["verdict"], "Needs Review")

    def make_rule_31101_alert(self, status="404", url="/favicon.ico"):
        alert = normalized_alert(
            "31101",
            data={"id": status, "url": url},
        )
        alert["decoder"]["name"] = "web-accesslog-iis-default"
        return alert

    def test_rule_31101_known_benign_paths_return_fp(self):
        for path in ("/favicon.ico", "/robots.txt"):
            with self.subTest(path=path):
                result = evaluate_alert(
                    self.make_rule_31101_alert(url=path)
                )

                self.assertEqual(result["verdict"], "FP")
                self.assertEqual(
                    result["reason_code"],
                    "KNOWN_BENIGN_WEB_RESOURCE_REQUEST",
                )
                self.assertTrue(result["requires_analyst_review"])

    def test_rule_31101_similar_but_different_paths_do_not_return_fp(self):
        for path in (
            "/robots.txt.evil",
            "/favicon.ico.bak",
            "/admin/favicon.ico",
            "/ROBOTS.TXT",
        ):
            with self.subTest(path=path):
                result = evaluate_alert(
                    self.make_rule_31101_alert(url=path)
                )
                self.assertEqual(result["verdict"], "Needs Review")

    def test_rule_31101_non_404_status_does_not_return_fp(self):
        for status in ("200", "403", "500"):
            with self.subTest(status=status):
                result = evaluate_alert(
                    self.make_rule_31101_alert(status=status)
                )
                self.assertEqual(result["verdict"], "Needs Review")

    def test_rule_31101_missing_or_invalid_evidence_does_not_return_fp(self):
        cases = (
            {"id": None, "url": "/favicon.ico"},
            {"id": "-", "url": "/favicon.ico"},
            {"id": "404", "url": None},
            {"id": "404", "url": "-"},
            {"id": "invalid", "url": "/robots.txt"},
        )

        for data in cases:
            with self.subTest(data=data):
                result = evaluate_alert(
                    self.make_rule_31101_alert(
                        status=data["id"],
                        url=data["url"],
                    )
                )
                self.assertEqual(result["verdict"], "Needs Review")

    def test_rule_31101_wrong_decoder_does_not_return_fp(self):
        alert = self.make_rule_31101_alert()
        alert["decoder"]["name"] = "another-decoder"

        result = evaluate_alert(alert)

        self.assertEqual(result["verdict"], "Needs Review")


if __name__ == "__main__":
    unittest.main()

