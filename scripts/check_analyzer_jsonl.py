"""Run analyzer against a Wazuh JSONL dataset."""

import json
import sys
from collections import Counter
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from app.analyzer import analyze_alert


def main():
    if len(sys.argv) != 2:
        print("Usage: python3 scripts/check_analyzer_jsonl.py PATH")
        return 2

    path = Path(sys.argv[1])

    if not path.is_absolute():
        path = PROJECT_ROOT / path

    if not path.is_file():
        print(f"File not found: {path}")
        return 2

    total = 0
    invalid_json = 0
    statuses = Counter()
    reasons = Counter()
    rule_status = Counter()

    with path.open(encoding="utf-8") as stream:
        for line_number, line in enumerate(stream, start=1):
            if not line.strip():
                continue

            try:
                alert = json.loads(line)
            except json.JSONDecodeError:
                invalid_json += 1
                continue

            total += 1
            result = analyze_alert(alert)

            status = result["processing_status"]
            statuses[status] += 1

            if status == "invalid_input":
                for error in result["errors"]:
                    reasons[error] += 1
            else:
                scope = result["scope"]
                rule_status[(scope["rule_id"], status)] += 1
                reasons[scope["reason_code"]] += 1

    print("========== ANALYZER PIPELINE CHECK ==========")
    print("Total JSON records:", total)
    print("Invalid JSON lines:", invalid_json)

    print("\n========== PROCESSING STATUS ==========")
    for status, count in sorted(statuses.items()):
        print(f"{status}: {count}")

    print("\n========== RULE / STATUS ==========")
    for (rule_id, status), count in sorted(rule_status.items()):
        print(f"Rule {rule_id} | {status}: {count}")

    print("\n========== REASONS / ERRORS ==========")
    for reason, count in sorted(reasons.items()):
        print(f"{reason}: {count}")

    accounted = sum(statuses.values()) == total

    print("\n========== RESULT ==========")
    print("PASS" if accounted and invalid_json == 0 else "CHECK REQUIRED")

    return 0 if accounted and invalid_json == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
