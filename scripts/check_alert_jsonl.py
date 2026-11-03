from __future__ import annotations

import json
import sys
from collections import Counter
from pathlib import Path

# Ensure repository root is available for imports.
PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from app.normalization import normalize_alert, validate_input


def main() -> int:
    if len(sys.argv) != 2:
        print("Usage: python3 scripts/check_alert_jsonl.py PATH_TO_JSONL")
        return 2

    path = Path(sys.argv[1])

    if not path.is_absolute():
        path = PROJECT_ROOT / path

    if not path.is_file():
        print(f"File not found: {path}")
        return 2

    total = 0
    invalid_json = 0
    invalid_schema = 0

    decoder_counts = Counter()
    rule_counts = Counter()
    errors = Counter()

    with path.open(encoding="utf-8") as stream:
        for line_number, line in enumerate(stream, start=1):
            if not line.strip():
                continue

            try:
                alert = json.loads(line)
            except json.JSONDecodeError as exc:
                invalid_json += 1
                errors[f"JSON line {line_number}: {exc.msg}"] += 1
                continue

            total += 1
            validation_errors = validate_input(alert)

            if validation_errors:
                invalid_schema += 1

                for error in validation_errors:
                    errors[error] += 1

                continue

            normalized = normalize_alert(alert)

            decoder_counts[normalized["decoder"]["name"]] += 1
            rule_counts[normalized["rule"]["id"]] += 1

    print("========== JSONL INPUT CONTRACT CHECK ==========")
    print("File:", path)
    print("Total JSON records:", total)
    print("Invalid JSON lines:", invalid_json)
    print("Schema-invalid records:", invalid_schema)
    print("Valid normalized records:", total - invalid_schema)

    print("\n========== VALID RECORDS BY DECODER ==========")

    for name, count in decoder_counts.most_common():
        print(f"{name}: {count}")

    print("\n========== TOP 15 VALID RULE IDS ==========")

    for rule_id, count in rule_counts.most_common(15):
        print(f"{rule_id}: {count}")

    print("\n========== VALIDATION ERRORS ==========")

    if errors:
        for error, count in errors.most_common():
            print(f"{count}x {error}")
    else:
        print("None")

    return 1 if invalid_json or invalid_schema else 0


if __name__ == "__main__":
    raise SystemExit(main())
