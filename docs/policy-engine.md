# TrustGate Policy as Code Engine

## Overview

The TrustGate policy engine evaluates enriched
security findings against configurable organizational
release requirements.

Security detection and release enforcement are
separate operations.

A scan containing findings may satisfy a policy
when none of those findings violate its requirements.

## Policy Configuration

Policies define:

- Required security scanners
- Required business asset context
- Maximum security report age
- Risk blocking thresholds
- Secret exposure enforcement
- Known exploitation enforcement
- Critical vulnerability enforcement
- Intelligence completeness requirements
- Provisional risk handling
- Temporary security exceptions

## Evaluation Process

1. Validate policy configuration.
2. Validate the enriched security report.
3. Verify report freshness.
4. Verify business context.
5. Verify required scanner coverage.
6. Evaluate individual security findings.
7. Apply eligible temporary exceptions.
8. Generate a release decision and audit evidence.

## Security Exceptions

Exceptions apply to an exact finding fingerprint.

Required information:

- Finding ID
- Approver identifier
- Remediation ticket
- Business justification
- Approval timestamp
- Expiration timestamp

Exceptions cannot exceed 30 days.

An active exception can waive a risk-threshold
violation only.

Exceptions cannot override enabled rules for
secret exposure, known exploited vulnerabilities,
critical vulnerabilities or incomplete intelligence.

Scanner execution failures cannot be waived.

## Decision Codes

| Exit Code | Decision |
| --- | --- |
| 0 | Release allowed by selected policy |
| 1 | Release blocked by policy violations |
| 2 | Invalid or incomplete security assessment |

CI/CD integrations must prevent release on any
nonzero exit code.

## Audit Evidence

The policy evaluation report includes:

- Policy name and environment
- Evaluation timestamp
- Source scan status
- Scanner execution coverage
- Individual finding decisions
- Blocking rule explanations
- Security exception status
- Canonical policy SHA-256 hash
- Canonical report SHA-256 hash

## Trust Boundary

Policies and reports must originate from trusted
sources.

Policy approval metadata is declarative and does
not authenticate an actual approver.

Hashes identify evaluated content but do not
provide authenticity or tamper protection.

Protected branches, independent policy review,
trusted CI execution and artifact verification
are required for stronger enforcement.

## Limitations

TrustGate risk scores are custom heuristics.

Report validation cannot prove that every relevant
file or package was examined by external scanners.

Provisional score bounds depend on the risk model
and its severity fallback assumptions.

Policy decisions do not guarantee that software
is completely secure.

Actual deployment and merge enforcement will be
implemented through CI/CD integration.
