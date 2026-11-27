import hashlib
import json
import math
import re

from datetime import datetime, timezone, timedelta

from trustgate.integrations.intelligence import extract_cves


OPERATIONS = {
    "scan-dependencies",
    "scan-secrets",
    "scan-sast",
    "scan-container",
    "scan-iac",
}

CATEGORY_OPERATIONS = {
    "dependency": "scan-dependencies",
    "secret": "scan-secrets",
    "sast": "scan-sast",
    "container": "scan-container",
    "iac": "scan-iac",
}

FINDING_ID = re.compile(r"[a-f0-9]{64}")

BLOCK_FIELDS = {
    "minimum_risk_score",
    "secrets",
    "known_exploited",
    "critical_vulnerabilities",
    "incomplete_intelligence",
    "use_provisional_upper_bound",
}


def require(condition, message):

    if not condition:
        raise RuntimeError(message)


def valid_number(value, low, high):

    return (
        type(value) in (int, float)
        and math.isfinite(value)
        and low <= value <= high
    )


def parse_time(value):

    require(isinstance(value, str), "Missing timestamp")

    timestamp = datetime.fromisoformat(
        value.replace("Z", "+00:00")
    )

    require(
        timestamp.tzinfo is not None,
        "Timestamp must include a timezone",
    )

    return timestamp.astimezone(timezone.utc)


def exact_keys(value, keys, label):

    require(
        isinstance(value, dict)
        and set(value) == set(keys),
        f"Invalid or unexpected fields in {label}",
    )


def digest(value):

    encoded = json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode("utf-8")

    return hashlib.sha256(encoded).hexdigest()


def validate_policy(policy):

    exact_keys(policy, {
        "schema_version",
        "name",
        "environment",
        "required_scanners",
        "required_context",
        "max_report_age_hours",
        "block",
        "exceptions",
    }, "policy")

    require(
        policy["schema_version"] == "1.0",
        "Unsupported policy schema",
    )

    for key in ("name", "environment"):

        require(
            isinstance(policy[key], str)
            and bool(policy[key].strip()),
            f"Invalid policy {key}",
        )

    required = policy["required_scanners"]

    require(
        isinstance(required, list)
        and bool(required)
        and all(
            isinstance(item, str)
            and item in OPERATIONS
            for item in required
        )
        and len(required) == len(set(required)),
        "Invalid required scanners",
    )

    context = policy["required_context"]

    exact_keys(context, {
        "asset_criticality",
        "exposure",
    }, "required_context")

    require(
        context["asset_criticality"] in (
            "low", "medium", "high"
        ),
        "Invalid asset criticality",
    )

    require(
        context["exposure"] in (
            "internal", "internet", "unknown"
        ),
        "Invalid asset exposure",
    )

    require(
        valid_number(
            policy["max_report_age_hours"], 1, 168
        ),
        "Invalid report age limit",
    )

    block = policy["block"]

    exact_keys(block, BLOCK_FIELDS, "block rules")

    require(
        valid_number(
            block["minimum_risk_score"], 0, 100
        ),
        "Risk threshold must be between 0 and 100",
    )

    for key in BLOCK_FIELDS - {"minimum_risk_score"}:

        require(
            type(block[key]) is bool,
            f"Policy rule {key} must be boolean",
        )

    exceptions = policy["exceptions"]

    require(
        isinstance(exceptions, list),
        "Exceptions must be a list",
    )

    seen = set()

    for exception in exceptions:

        exact_keys(exception, {
            "finding_id",
            "approved_by",
            "ticket",
            "justification",
            "approved_at",
            "expires_at",
        }, "security exception")

        for field in (
            "finding_id",
            "approved_by",
            "ticket",
            "justification",
        ):

            require(
                isinstance(exception[field], str)
                and bool(exception[field].strip()),
                f"Missing exception {field}",
            )

        finding_id = exception["finding_id"]

        require(
            FINDING_ID.fullmatch(finding_id) is not None,
            "Invalid exception finding identity",
        )

        require(
            finding_id not in seen,
            "Duplicate security exception",
        )

        seen.add(finding_id)

        approved = parse_time(exception["approved_at"])
        expires = parse_time(exception["expires_at"])

        require(
            timedelta(0)
            < expires - approved
            <= timedelta(days=30),
            "Exception duration must not exceed 30 days",
        )

    return policy


def validate_report(report, policy, now):

    require(
        isinstance(report, dict),
        "Invalid security report",
    )

    require(
        report.get("schema_version") == "1.2"
        and report.get("operation") == "enrich"
        and report.get("source_operation") == "scan",
        "Expected a TrustGate enriched unified report",
    )

    require(
        report.get("status") in ("passed", "blocked")
        and type(report.get("scanner_errors")) is int
        and report["scanner_errors"] == 0,
        "Security assessment failed or is incomplete",
    )

    require(
        report.get("risk_context")
        == policy["required_context"],
        "Risk report business context does not match policy",
    )

    started = parse_time(report.get("started_at"))
    enriched = parse_time(report.get("enriched_at"))

    max_age = timedelta(
        hours=policy["max_report_age_hours"]
    )

    require(
        started <= enriched <= now,
        "Invalid report timestamp sequence",
    )

    require(
        now - started <= max_age,
        "Security scan is stale; run a new scan",
    )

    executions = report.get("scanner_results")

    require(
        isinstance(executions, list),
        "Missing scanner execution records",
    )

    coverage = {
        operation: []
        for operation in OPERATIONS
    }

    valid_states = {
        "passed",
        "blocked",
        "not_applicable",
        "not_run",
    }

    for execution in executions:

        require(
            isinstance(execution, dict),
            "Invalid scanner execution record",
        )

        operation = execution.get("operation")
        status = execution.get("status")
        count = execution.get("total_findings")

        require(
            operation in OPERATIONS
            and status in valid_states,
            "Scanner failed or returned invalid status",
        )

        require(
            type(count) is int and count >= 0,
            "Invalid scanner finding count",
        )

        require(
            (status == "blocked") == (count > 0),
            "Scanner status conflicts with finding count",
        )

        coverage[operation].append(status)

    for operation, states in coverage.items():

        require(
            bool(states),
            f"Missing scanner coverage: {operation}",
        )

    for operation in policy["required_scanners"]:

        require(
            all(
                state in ("passed", "blocked")
                for state in coverage[operation]
            ),
            f"Required scanner did not execute: {operation}",
        )

    findings = report.get("findings")

    require(
        isinstance(findings, list)
        and report.get("total_findings") == len(findings),
        "Inconsistent report finding count",
    )

    require(
        report["status"]
        == ("blocked" if findings else "passed"),
        "Report status conflicts with findings",
    )

    identities = set()
    represented = set()

    for finding in findings:

        require(
            isinstance(finding, dict),
            "Invalid security finding",
        )

        identity = finding.get("finding_id", "")

        require(
            isinstance(identity, str)
            and FINDING_ID.fullmatch(identity) is not None
            and identity not in identities,
            "Missing, invalid or duplicate finding ID",
        )

        identities.add(identity)

        category = finding.get("category")

        require(
            category in CATEGORY_OPERATIONS,
            "Unsupported finding category",
        )

        operation = CATEGORY_OPERATIONS[category]

        require(
            "blocked" in coverage[operation],
            "Finding conflicts with scanner coverage",
        )

        represented.add(operation)

        risk = finding.get("risk")

        require(
            isinstance(risk, dict),
            "Missing risk assessment",
        )

        score = risk.get("score")
        upper = risk.get("upper_bound")

        require(
            valid_number(score, 0, 100)
            and valid_number(upper, score, 100)
            and type(risk.get("provisional")) is bool,
            "Invalid risk score",
        )

        require(
            risk["provisional"] or score == upper,
            "Non-provisional risk has unequal bounds",
        )

        records = finding.get("intelligence")
        cves = finding.get("cves")

        require(
            isinstance(records, list)
            and isinstance(cves, list)
            and cves == extract_cves(finding),
            "Invalid CVE intelligence data",
        )

        require(
            all(
                isinstance(record, dict)
                for record in records
            ),
            "Invalid intelligence record",
        )

        require(
            sorted(record.get("cve", "") for record in records)
            == cves,
            "CVE intelligence records do not match finding",
        )

        for record in records:

            for source in ("nvd", "epss", "kev"):

                require(
                    isinstance(record.get(source), dict),
                    "Missing intelligence source record",
                )

            nvd = record["nvd"]
            epss = record["epss"]
            kev = record["kev"]

            if nvd.get("status") == "available":

                require(
                    valid_number(
                        nvd.get("cvss_score"), 0, 10
                    ),
                    "Invalid CVSS score",
                )

            if epss.get("status") == "available":

                require(
                    valid_number(
                        epss.get("score"), 0, 1
                    ),
                    "Invalid EPSS probability",
                )

            if kev.get("status") == "available":

                require(
                    type(kev.get("listed")) is bool,
                    "Invalid KEV membership",
                )

    for operation, states in coverage.items():

        require(
            "blocked" not in states
            or operation in represented,
            "Blocked scanner has no represented findings",
        )

    return coverage


def intelligence_complete(finding):

    records = finding["intelligence"]

    needs_intelligence = (
        finding["category"] in (
            "dependency", "container"
        )
        or bool(finding["cves"])
    )

    if not needs_intelligence:
        return True

    return bool(records) and all(
        record[source].get("status") == "available"
        for record in records
        for source in ("nvd", "epss", "kev")
    )


def evaluate_policy(report, policy, now=None):

    now = now or datetime.now(timezone.utc)

    validate_policy(policy)
    coverage = validate_report(report, policy, now)

    rules = policy["block"]

    exceptions = {
        item["finding_id"]: item
        for item in policy["exceptions"]
    }

    exception_audit = {}

    for finding_id, item in exceptions.items():

        approved = parse_time(item["approved_at"])
        expires = parse_time(item["expires_at"])

        if now < approved:
            state = "not_yet_active"
        elif now >= expires:
            state = "expired"
        else:
            state = "active"

        exception_audit[finding_id] = {
            **item,
            "state": state,
            "used": False,
        }

    decisions = []

    for finding in report["findings"]:

        reasons = []

        identity = finding["finding_id"]
        risk = finding["risk"]
        records = finding["intelligence"]

        score = risk["score"]

        if (
            rules["use_provisional_upper_bound"]
            and risk["provisional"]
        ):
            score = risk["upper_bound"]

        if (
            rules["secrets"]
            and finding["category"] == "secret"
        ):
            reasons.append("secret_exposure")

        if rules["known_exploited"] and any(
            record["kev"].get("listed") is True
            for record in records
        ):
            reasons.append("known_exploited")

        critical = (
            finding.get("severity") == "CRITICAL"
            or any(
                valid_number(
                    record["nvd"].get("cvss_score"),
                    9,
                    10,
                )
                for record in records
            )
        )

        if rules["critical_vulnerabilities"] and critical:
            reasons.append("critical_vulnerability")

        if (
            rules["incomplete_intelligence"]
            and not intelligence_complete(finding)
        ):
            reasons.append("incomplete_intelligence")

        if score >= rules["minimum_risk_score"]:
            reasons.append("risk_threshold")

        decision = "block" if reasons else "allow"

        exception = exception_audit.get(identity)

        if (
            reasons == ["risk_threshold"]
            and exception is not None
            and exception["state"] == "active"
        ):
            decision = "exception"
            exception["used"] = True

        decisions.append({
            "finding_id": identity,
            "identifier": finding.get("identifier"),
            "category": finding["category"],
            "asset": (
                finding.get("package")
                or finding.get("resource")
                or finding.get("file")
                or finding.get("scan_target")
            ),
            "risk_score": risk["score"],
            "evaluated_score": score,
            "provisional": risk["provisional"],
            "decision": decision,
            "reasons": reasons,
            "exception_ticket": (
                exception["ticket"]
                if exception is not None else None
            ),
            "exception_state": (
                exception["state"]
                if exception is not None else None
            ),
        })

    blocked = sum(
        item["decision"] == "block"
        for item in decisions
    )

    waived = sum(
        item["decision"] == "exception"
        for item in decisions
    )

    allowed = sum(
        item["decision"] == "allow"
        for item in decisions
    )

    return {
        "schema_version": "1.3",
        "platform": "TrustGate",
        "operation": "evaluate",
        "policy": policy["name"],
        "environment": policy["environment"],
        "evaluated_at": now.isoformat(),
        "source_target": report.get("target"),
        "source_scan_status": report["status"],
        "source_report_sha256": digest(report),
        "policy_sha256": digest(policy),
        "decision": "block" if blocked else "allow",
        "status": "blocked" if blocked else "passed",
        "exit_code": 1 if blocked else 0,
        "scanner_coverage": coverage,
        "total_findings": len(decisions),
        "blocked_findings": blocked,
        "allowed_findings": allowed,
        "excepted_findings": waived,
        "finding_decisions": decisions,
        "exception_audit": list(exception_audit.values()),
    }
