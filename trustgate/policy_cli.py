import argparse
import json
import sys

from pathlib import Path

from trustgate.engine.policy import evaluate_policy


def reject_duplicate_keys(pairs):

    result = {}

    for key, value in pairs:

        if key in result:
            raise RuntimeError(
                f"Duplicate JSON field: {key}"
            )

        result[key] = value

    return result


def reject_constant(value):

    raise RuntimeError(
        f"Invalid JSON number: {value}"
    )


def load_json(path):

    return json.loads(
        Path(path).read_text(encoding="utf-8"),
        object_pairs_hook=reject_duplicate_keys,
        parse_constant=reject_constant,
    )


def display_decision(result, summary_only=False):

    print("=" * 65)
    print("TRUSTGATE - RELEASE POLICY EVALUATION")
    print("=" * 65)

    print("Policy:", result["policy"])
    print("Environment:", result["environment"])
    print("Evaluated at:", result["evaluated_at"])
    print("Source scan status:", result["source_scan_status"])

    print("\nSCANNER COVERAGE")
    print("-" * 65)

    for scanner, states in sorted(
        result["scanner_coverage"].items()
    ):

        print(
            f"{scanner:22} "
            + ", ".join(states).upper()
        )

    print("\nPOLICY EVALUATION SUMMARY")
    print("-" * 65)

    print("Total findings:", result["total_findings"])
    print("Blocking findings:", result["blocked_findings"])
    print("Allowed findings:", result["allowed_findings"])
    print("Approved exceptions:", result["excepted_findings"])

    if not summary_only:

        print("\nFINDING DECISIONS")
        print("-" * 65)

        for item in result["finding_decisions"]:

            print(
                f"{item['decision'].upper():10} | "
                f"{item['evaluated_score']:5.1f} | "
                f"{item['identifier']} | "
                f"{item['asset']}"
            )

            for reason in item["reasons"]:
                print("  Rule:", reason)

            if item["exception_ticket"]:

                print(
                    "  Exception:",
                    item["exception_ticket"],
                    item["exception_state"],
                )

            print("  Finding ID:", item["finding_id"])

    print("\nDECISION EVIDENCE")
    print("-" * 65)

    print("Policy SHA-256:", result["policy_sha256"])
    print("Report SHA-256:", result["source_report_sha256"])

    print("\n" + "=" * 65)

    if result["decision"] == "allow":
        print("[ALLOWED] Release satisfies selected policy")

    else:
        print("[BLOCKED] Release violates selected policy")

    print("=" * 65)


def main(argv=None):

    parser = argparse.ArgumentParser(
        prog="trustgate evaluate",
        description="Evaluate a security release policy",
    )

    parser.add_argument(
        "--target",
        required=True,
        help="Enriched TrustGate risk report",
    )

    parser.add_argument(
        "--policy",
        required=True,
        help="Trusted organizational policy JSON file",
    )

    parser.add_argument(
        "--format",
        choices=["text", "json"],
        default="text",
    )

    parser.add_argument(
        "--summary",
        action="store_true",
    )

    args = parser.parse_args(argv)

    if args.summary and args.format == "json":
        parser.error("--summary requires text output")

    try:

        report = load_json(args.target)
        policy = load_json(args.policy)

        result = evaluate_policy(
            report,
            policy,
        )

    except Exception as error:

        result = {
            "schema_version": "1.3",
            "platform": "TrustGate",
            "operation": "evaluate",
            "decision": "error",
            "status": "error",
            "exit_code": 2,
            "error": str(error),
        }

    if args.format == "json":

        print(json.dumps(
            result,
            indent=2,
            allow_nan=False,
        ))

    elif result["decision"] == "error":

        print(
            f"[ERROR] {result['error']}",
            file=sys.stderr,
        )

        print(
            "[DENIED] Release assessment incomplete",
            file=sys.stderr,
        )

    else:

        display_decision(
            result,
            summary_only=args.summary,
        )

    return result["exit_code"]


if __name__ == "__main__":
    sys.exit(main())
