# TrustGate Risk Scoring Model

## Overview

TrustGate combines vulnerability intelligence,
scanner severity and business context to prioritize
security findings.

The TrustGate score is a custom prioritization
heuristic, not an official CVSS or EPSS score.

## Intelligence Sources

- NIST National Vulnerability Database
- FIRST Exploit Prediction Scoring System
- CISA Known Exploited Vulnerabilities Catalog

## CVE Risk Model

| Factor | Maximum Points |
| --- | --- |
| CVSS or scanner severity | 40 |
| EPSS probability | 20 |
| Known exploitation | 20 |
| Internet exposure | 10 |
| Business criticality | 10 |

The maximum score is 100.

CVSS contribution is the CVSS base score multiplied
by four.

EPSS contribution is the probability multiplied
by twenty.

CISA KEV membership contributes twenty points and
enforces a minimum final risk score of 75.

## Non-CVE Control Findings

Secrets, source-code weaknesses and infrastructure
misconfigurations generally use the control-finding
model.

Scanner severity contributes up to 80 points.
Business context contributes up to 20 points.

## Priority Thresholds

| Priority | Score |
| --- | --- |
| P1 Critical | 75-100 |
| P2 High | 55-74.9 |
| P3 Medium | 30-54.9 |
| P4 Low | 0-29.9 |

## Missing Intelligence

Missing information is explicitly recorded.

TrustGate calculates a known score contribution
and an upper bound based on missing inputs.

Provisional scores must not be interpreted as
confirmed low-risk findings.

The upper bound is a model-based range, not a
statistical confidence interval.

## API Usage

Public intelligence responses are cached locally
for up to 24 hours.

NVD requests are rate limited and bounded by the
nvd-limit command-line argument.

API failures and unqueried records are reported
as incomplete intelligence.

## Business Context

Asset criticality and exposure are supplied by the
operator. They are not automatically discovered.

## Security Decisions

Risk enrichment preserves the original scan
decision.

Configurable risk-based release enforcement will
be introduced in the Policy as Code engine.

## Limitations

The model has not been empirically calibrated.

EPSS estimates exploitation probability for a CVE,
not the probability that a specific deployment
will be compromised.

Absence from CISA KEV does not demonstrate absence
of real-world exploitation.

The model does not establish application
reachability or actual exploitability.
