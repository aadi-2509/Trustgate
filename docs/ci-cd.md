# TrustGate CI/CD Security Architecture

## Overview

TrustGate integrates risk-based security decisions
into GitHub Actions workflows.

The security pipeline executes scanning, vulnerability
intelligence enrichment and policy evaluation.

## Pull Request Workflow

The TrustGate CI workflow runs on pull requests
targeting main and pushes to main.

It contains two independent jobs:

1. Automated software regression tests.
2. Application release security evaluation.

The release gate evaluates demo/release-app using
the ci-demo security policy.

## Full Security Assessment

The manually triggered assessment runs all five
security engines against controlled demonstration
fixtures and an exported Docker image.

The production policy determines the final decision.

The intentionally vulnerable demonstration is
expected to fail the release gate.

## Security Evidence

Each pipeline generates:

- scan.json
- risk.json
- decision.json

Reports are uploaded as GitHub Actions artifacts
with a retention period of seven days.

## Exit Codes

| Code | Meaning |
| --- | --- |
| 0 | Release allowed |
| 1 | Release blocked by policy |
| 2 | Incomplete or failed assessment |

The scanning and enrichment stages may return
exit code 1 without immediately stopping the
pipeline.

The final policy evaluation controls the release
decision.

Execution errors prevent release.

## CI Security Controls

- Read-only repository permissions
- Action references pinned to commit SHAs
- Separate security scanner environments
- Direct scanner version pinning
- Binary checksum verification
- Base branch engine and policy checkout
- Disabled checkout credential persistence
- Job execution timeouts
- Security evidence retention

## Trust Boundary

The candidate application is scanned as data.

The release gate uses the base branch's TrustGate
implementation and policies during pull requests.

Candidate project tests execute separately on
a GitHub-hosted runner without configured secrets.

The workflow definition can still be modified by
a proposed pull request. Independent review or
centrally enforced workflows are needed for stronger
production enforcement.

Reports are not signed attestations.

Public workflow artifacts must contain demonstration
data only, not confidential production findings.

## Branch Protection

Configure main to require the unit-tests and
release-gate status checks before merging.

Restrict bypass permissions where supported.

The intentionally failing full-assessment workflow
must not be configured as a required check.

## Local Pipeline Execution

```bash
python scripts/run_security_gate.py \
  --target demo/release-app \
  --policy policies/ci-demo.json \
  --output reports/ci-demo
```

## Limitations

- Pull request assessment is scoped to demo/release-app.
- The complete repository is not certified as secure.
- External intelligence and vulnerability databases
  may be unavailable or incomplete.
- Direct tool versions are pinned, but transitive
  Python dependencies are not fully locked.
- Artifact signing and provenance remain upcoming.
