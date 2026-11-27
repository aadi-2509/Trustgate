# TrustGate Automated Vulnerability Remediation

## Overview

TrustGate provides controlled remediation of
vulnerable pinned Python dependencies.

The engine converts dependency vulnerability
findings into proposed version upgrades and
validates candidates before applying changes.

## Remediation Workflow

1. Parse and validate the dependency manifest.
2. Scan the original dependency versions.
3. Group vulnerability findings by package.
4. Analyze advisory fixed versions.
5. Select eligible upgrade candidates.
6. Generate a proposed dependency manifest.
7. Rescan proposed dependencies.
8. Produce a remediation plan.
9. Require explicit operator approval.
10. Validate plan and manifest integrity.
11. Perform a fresh candidate scan.
12. Apply verified changes atomically.
13. Generate remediation evidence.

## Upgrade Selection

The engine selects the highest minimum eligible
fixed version across the package's advisories.

Downgrades, prereleases and unsupported version
changes are rejected.

Major-version upgrades are disabled by default.

A proposed version must pass a candidate scan.

## Usage

Generate a plan:

```bash
trustgate remediate plan \
  --target requirements.txt \
  --output reports/remediation/plan.json
```

Review the proposed manifest and upgrade details
before applying the plan.

Apply an approved plan:

```bash
trustgate remediate apply \
  --target requirements.txt \
  --plan reports/remediation/plan.json \
  --approve
```

## Plan States

| State | Meaning |
| --- | --- |
| ready | Candidate scan reports no findings |
| blocked | Automatic remediation cannot proceed |
| no_changes | Original scan reports no findings |

## Security Controls

- Strict pinned dependency validation
- Package name normalization
- Downgrade prevention
- Major-version upgrade restrictions
- Candidate vulnerability rescanning
- Explicit operator approval
- Original manifest hash validation
- Proposed manifest hash validation
- Stale plan rejection
- Fresh security assessment before application
- Atomic dependency file replacement

## Remediation Evidence

TrustGate records:

- Original dependency versions
- Proposed dependency versions
- Vulnerability identifiers
- Original and proposed file hashes
- Resolved findings
- Remaining findings
- Newly introduced findings
- Manual remediation requirements
- Application timestamp

## Limitations

The current implementation supports explicitly
pinned Python requirements only.

It does not perform full transitive dependency
resolution or application compatibility analysis.

Candidate selection is a conservative heuristic,
not a complete dependency constraint solver.

A successful vulnerability scan does not guarantee
that an upgraded package is free of security issues.

Application tests and full release security
assessment are required before deployment.

Plan hashes detect content inconsistencies but
do not provide cryptographic authenticity.

The engine assumes a trusted operator, trusted
local plans and a stable local filesystem.

The engine does not automatically merge changes
or deploy software.

Automated pull request creation and CI-based
remediation approval remain future improvements.
