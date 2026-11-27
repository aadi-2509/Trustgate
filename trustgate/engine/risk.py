from collections import Counter
from datetime import datetime, timezone

from trustgate.integrations.intelligence import (
    extract_cves,
)


SEVERITY_POINTS = {
    "CRITICAL": 40,
    "HIGH": 32,
    "MEDIUM": 22,
    "LOW": 10,
}

ASSET_POINTS = {
    "low": 2,
    "medium": 5,
    "high": 10,
}


def priority(score):

    if score >= 75:
        return "P1"

    if score >= 55:
        return "P2"

    if score >= 30:
        return "P3"

    return "P4"


def score_finding(
    finding,
    intelligence=None,
    asset_criticality="medium",
    exposure="unknown",
):

    intelligence = intelligence or {}

    category = finding.get("category")

    severity = str(
        finding.get("severity") or "UNKNOWN"
    ).upper()

    uses_cve_model = category in (
        "dependency",
        "container",
    ) or bool(intelligence.get("cve"))

    reasons = []
    missing = []
    lower = 0
    upper = 0

    nvd = intelligence.get("nvd", {})
    epss = intelligence.get("epss", {})
    kev = intelligence.get("kev", {})

    # Technical severity

    cvss = nvd.get("cvss_score")

    if uses_cve_model and cvss is not None:

        points = float(cvss) * 4

        lower += points
        upper += points

        reasons.append({
            "factor": "CVSS",
            "points": points,
            "source": nvd.get("metric_source"),
        })

    elif severity in SEVERITY_POINTS:

        points = SEVERITY_POINTS[severity]

        if not uses_cve_model:
            points *= 2

        lower += points
        upper += points

        reasons.append({
            "factor": "Scanner severity",
            "points": points,
            "value": severity,
        })

        if uses_cve_model:
            missing.append("NVD CVSS unavailable")

    else:

        upper += 40 if uses_cve_model else 80

        missing.append(
            "Technical severity unavailable"
        )

    # Exploitation intelligence

    if uses_cve_model:

        if not intelligence.get("cve"):
            missing.append("No CVE identifier available")

        probability = epss.get("score")

        if probability is not None:

            points = float(probability) * 20

            lower += points
            upper += points

            reasons.append({
                "factor": "EPSS",
                "points": points,
                "probability": probability,
            })

        else:

            upper += 20
            missing.append("EPSS unavailable")

        if kev.get("listed") is True:

            lower += 20
            upper += 20

            reasons.append({
                "factor": "CISA KEV",
                "points": 20,
                "value": "Known exploitation",
            })

        elif kev.get("listed") is False:

            reasons.append({
                "factor": "CISA KEV",
                "points": 0,
                "value": "Not listed in retrieved catalog",
            })

        else:

            upper += 20
            missing.append("KEV status unavailable")

    # Business context

    if exposure == "internet":

        lower += 10
        upper += 10

        reasons.append({
            "factor": "Internet exposure",
            "points": 10,
        })

    elif exposure == "unknown":

        upper += 10
        missing.append("Asset exposure unknown")

    else:

        reasons.append({
            "factor": "Internet exposure",
            "points": 0,
            "value": "Internal",
        })

    asset_points = ASSET_POINTS[asset_criticality]

    lower += asset_points
    upper += asset_points

    reasons.append({
        "factor": "Asset criticality",
        "points": asset_points,
        "value": asset_criticality,
    })

    # Conservative priority floor for known exploitation.

    if kev.get("listed") is True:

        adjustment = max(0, 75 - lower)

        lower = max(lower, 75)
        upper = max(upper, 75)

        reasons.append({
            "factor": "Known exploitation priority floor",
            "points": adjustment,
        })

    lower = round(min(100, lower), 1)
    upper = round(min(100, max(lower, upper)), 1)

    return {
        "model": (
            "cve-v1" if uses_cve_model
            else "control-finding-v1"
        ),
        "score": lower,
        "upper_bound": upper,
        "priority": priority(lower),
        "possible_priority": priority(upper),
        "provisional": bool(missing),
        "missing_information": missing,
        "explanation": reasons,
    }


def enrich_report(
    report,
    client,
    asset_criticality="medium",
    exposure="unknown",
    nvd_limit=8,
):

    if report.get("operation") != "scan":
        raise RuntimeError(
            "Expected a unified TrustGate scan report"
        )

    if report.get("status") not in ("passed", "blocked"):
        raise RuntimeError(
            "Cannot enrich an unsuccessful security scan"
        )

    findings = report.get("findings")

    if not isinstance(findings, list):
        raise RuntimeError("Invalid report findings")

    if report.get("total_findings") != len(findings):
        raise RuntimeError("Inconsistent finding count")

    if report.get("scanner_errors", 0):
        raise RuntimeError("Report contains scanner errors")

    cves = sorted({
        cve
        for finding in findings
        for cve in extract_cves(finding)
    })

    intelligence = client.collect(
        cves,
        nvd_limit=nvd_limit,
    )

    enriched = []

    for original in findings:

        finding = dict(original)

        identifiers = extract_cves(finding)

        records = [
            intelligence.get(cve, {"cve": cve})
            for cve in identifiers
        ]

        if records:

            assessments = [
                score_finding(
                    finding,
                    record,
                    asset_criticality,
                    exposure,
                )
                for record in records
            ]

            selected = max(
                range(len(assessments)),
                key=lambda index: (
                    assessments[index]["score"],
                    assessments[index]["upper_bound"],
                ),
            )

            risk = dict(assessments[selected])

            risk["upper_bound"] = max(
                item["upper_bound"]
                for item in assessments
            )

            risk["possible_priority"] = priority(
                risk["upper_bound"]
            )

            risk["provisional"] = any(
                item["provisional"]
                for item in assessments
            )

            risk["missing_information"] = sorted({
                reason
                for item in assessments
                for reason in item["missing_information"]
            })

            risk["selected_cve"] = (
                records[selected]["cve"]
            )

        else:

            risk = score_finding(
                finding,
                None,
                asset_criticality,
                exposure,
            )

        finding["cves"] = identifiers
        finding["intelligence"] = records
        finding["risk"] = risk

        enriched.append(finding)

    enriched.sort(
        key=lambda item: (
            -item["risk"]["score"],
            -item["risk"]["upper_bound"],
            item.get("finding_id", ""),
        )
    )

    counts = Counter(
        item["risk"]["priority"]
        for item in enriched
    )

    provisional = sum(
        item["risk"]["provisional"]
        for item in enriched
    )

    incomplete_cves = sum(
        record["nvd"].get("status") != "available"
        or record["epss"].get("status") != "available"
        or record["kev"].get("status") != "available"
        for record in intelligence.values()
    )

    unmatched = sum(
        item.get("category") in (
            "dependency", "container"
        ) and not item["cves"]
        for item in enriched
    )

    result = dict(report)

    result.update({
        "schema_version": "1.2",
        "operation": "enrich",
        "source_operation": "scan",
        "enriched_at": datetime.now(
            timezone.utc
        ).isoformat(),
        "risk_context": {
            "asset_criticality": asset_criticality,
            "exposure": exposure,
        },
        "intelligence_summary": {
            "unique_cves": len(cves),
            "incomplete_cves": incomplete_cves,
            "findings_without_cve": unmatched,
            "known_exploited_cves": sum(
                record["kev"].get("listed") is True
                for record in intelligence.values()
            ),
            "nvd_available": sum(
                record["nvd"].get("status") == "available"
                for record in intelligence.values()
            ),
            "status": (
                "partial"
                if incomplete_cves or unmatched
                else "complete"
            ) if cves or unmatched else "not_applicable",
        },
        "risk_summary": {
            level: counts.get(level, 0)
            for level in ("P1", "P2", "P3", "P4")
        },
        "provisional_findings": provisional,
        "findings": enriched,
    })

    return result
