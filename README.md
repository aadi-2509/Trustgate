# TrustGate

Unified Software Supply Chain Security and
Risk-Based DevSecOps Automation Platform.

## Overview

TrustGate combines established security scanners
with custom repository discovery, scanner
orchestration, vulnerability intelligence,
explainable risk prioritization and configurable
release security policies.

## Security Engines

| Engine | Capability |
| --- | --- |
| pip-audit | Software Composition Analysis |
| Gitleaks | Secret and credential detection |
| Semgrep | Static Application Security Testing |
| Trivy | Container vulnerability scanning |
| Checkov | Terraform infrastructure security |

## Vulnerability Intelligence

| Source | Capability |
| --- | --- |
| NIST NVD | CVE and CVSS intelligence |
| FIRST EPSS | Exploitation probability |
| CISA KEV | Known exploited vulnerabilities |

## Implemented Features

- Unified repository security scanning
- Automatic repository discovery
- Five integrated security engines
- Custom Python SAST rules
- Temporary repository snapshots
- Security finding normalization
- SHA-256 finding fingerprints
- Scoped vulnerability deduplication
- Credential redaction
- Scanner execution tracking
- Versioned JSON security reporting
- Remediation comparison
- CVE alias extraction
- Vulnerability intelligence enrichment
- Intelligence caching and API rate limiting
- Explainable risk prioritization
- Business-context-aware risk assessment
- Provisional risk scores
- Configurable Policy as Code
- Required scanner coverage enforcement
- Security report freshness validation
- Risk-based release decisions
- Expiring finding-specific security exceptions
- Auditable decision reports
- Fail-closed error handling
- Automated regression tests

## Installation

Requirements:

- Python 3.10 or higher
- Git
- Gitleaks
- Semgrep
- Trivy
- Checkov
- Docker for building demonstration images

Install TrustGate:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e .
```

Install external scanners separately and ensure
they are available in PATH.

## Usage

### Repository Security Scan

```bash
trustgate scan \
  --target ./application \
  --summary
```

### Repository and Container Scan

```bash
trustgate scan \
  --target ./application \
  --image application-image.tar \
  --format json \
  > reports/unified-scan.json
```

### Vulnerability Intelligence

```bash
trustgate enrich \
  --target reports/unified-scan.json \
  --asset-criticality high \
  --exposure internet \
  --format json \
  > reports/risk-report.json
```

### Production Release Policy

```bash
trustgate evaluate \
  --target reports/risk-report.json \
  --policy policies/production.json \
  --summary
```

### Export Policy Decision

```bash
trustgate evaluate \
  --target reports/risk-report.json \
  --policy policies/production.json \
  --format json \
  > reports/policy-decision.json
```

### Individual Security Scanners

```bash
trustgate scan-dependencies --target requirements.txt
trustgate scan-secrets --target ./application
trustgate scan-sast --target ./application
trustgate scan-iac --target ./infrastructure
trustgate scan-container --target application-image.tar
```

### Generate Demonstration Repository

```bash
DEMO=$(python scripts/create_demo_repository.py)
trustgate scan --target "$DEMO" --summary
```

Demonstration files are intentionally insecure.
Do not execute or deploy vulnerable fixtures.

### Automated Regression Tests

```bash
python -m unittest discover -s tests -v
```

## Architecture

Repository Discovery
    -> Scanner Orchestration
    -> Security Scanner Adapters
    -> Finding Normalization
    -> Fingerprinting and Deduplication
    -> Vulnerability Intelligence
    -> Explainable Risk Prioritization
    -> Policy Evaluation
    -> Release Decision and Audit Evidence

## Risk Priorities

| Priority | Score |
| --- | --- |
| P1 Critical | 75-100 |
| P2 High | 55-74.9 |
| P3 Medium | 30-54.9 |
| P4 Low | 0-29.9 |

See docs/risk-model.md for methodology.

## Policy as Code

TrustGate includes configurable production
and development security policies.

Policies support risk thresholds, required
security scanners, report freshness, intelligence
requirements and temporary finding exceptions.

See docs/policy-engine.md for technical details.

## Exit Codes

| Code | Meaning |
| --- | --- |
| 0 | Selected security operation passed |
| 1 | Security findings or policy violations |
| 2 | Invalid or incomplete security assessment |

Policy evaluation is distinct from vulnerability
detection. A report containing findings can satisfy
a policy without all findings being remediated.

## Current Limitations

- Intended for trusted repositories and reports.
- Temporary snapshots are not complete sandboxes.
- Dependency scanning supports pinned Python packages.
- Transitive dependency resolution is not implemented.
- Secret scanning does not include Git history.
- SAST uses a limited custom Python ruleset.
- Container scanning requires exported image archives.
- IaC scanning focuses on Terraform.
- Scanner coverage requires further verification.
- Public intelligence APIs may return incomplete data.
- Risk scores are uncalibrated custom heuristics.
- Business context is supplied manually.
- Exception approvers are not independently authenticated.
- Reports and policies are not digitally signed.
- Policy evaluation is local; CI/CD merge enforcement
  has not yet been implemented.
- Successful scans do not guarantee software security.

## Roadmap

- Protected policy review and approval controls
- Artifact signing and provenance
- Centralized security dashboard
- Multi-repository integration

## Project Status

Version 0.15.0 - Active development.

## CI/CD Security Automation

TrustGate includes two GitHub Actions workflows:

- Automated pull request security assessment
- Comprehensive five-engine security assessment

The CI pipeline runs automated tests, performs
security scanning, enriches vulnerability findings,
evaluates release policies and uploads audit evidence.

The reusable security gate runner supports local
and CI execution.

Branch protection must be enabled separately to
prevent merges when required security checks fail.

See [CI/CD Architecture](docs/ci-cd.md) for details.

## Software Supply Chain Verification

TrustGate integrates Syft and Cosign to generate
CycloneDX software inventories and signed artifact
integrity manifests.

Implemented capabilities include:

- Docker image software inventories
- CycloneDX SBOM generation
- SHA-256 artifact fingerprinting
- Cryptographic manifest signing
- Trusted public key verification
- Artifact and SBOM tamper detection
- Signed software evidence bundles
- Automated artifact integrity regression tests

```bash
trustgate artifact --help
```

See [Artifact Security](docs/artifact-security.md)
for architecture, usage and security limitations.

The current implementation provides local artifact
integrity verification. CI-based keyless signing,
verified build provenance and deployment enforcement
remain on the roadmap.

## Automated Vulnerability Remediation

TrustGate implements controlled remediation
of vulnerable pinned Python dependencies.

Capabilities include:

- Automated vulnerability-to-fix correlation
- Dependency version analysis
- Major-version upgrade restrictions
- Verified upgrade candidate selection
- Structured remediation plans
- Explicit approval before modification
- Stale remediation plan rejection
- Fresh candidate security scanning
- Before-and-after vulnerability comparison
- Atomic dependency manifest updates

Generate a remediation plan:

```bash
trustgate remediate plan \
  --target requirements.txt \
  --output reports/remediation/plan.json
```

Apply an approved plan:

```bash
trustgate remediate apply \
  --target requirements.txt \
  --plan reports/remediation/plan.json \
  --approve
```

See [Remediation Engine](docs/remediation-engine.md)
for the architecture, security controls and limitations.

## Continuous Vulnerability Monitoring

TrustGate includes a persistent SQLite-based
vulnerability management subsystem.

Capabilities include:

- Historical security assessments
- Vulnerability lifecycle management
- New, open, resolved and reopened findings
- Priority-based remediation SLA tracking
- Overdue vulnerability identification
- Scanner coverage fingerprinting
- Scheduled vulnerability assessments
- Asset-level finding isolation

```bash
trustgate monitor --help
```

See [Continuous Monitoring](docs/continuous-monitoring.md)
for architecture, usage and limitations.

## Kubernetes Deployment Security

TrustGate provides preventive deployment security
using native Kubernetes admission policies,
Restricted Pod Security Standards and RBAC.

Features include:

- Native CEL Policy as Code
- Unauthorized container image rejection
- Container resource enforcement
- Least-privilege workload identities
- Hardened non-root containers
- Automated deployment
- Automated runtime security verification
- Structured security evidence

### Deploy

```bash
bash scripts/deploy_kubernetes.sh
```

### Verify Security Controls

```bash
python scripts/verify_kubernetes.py
```

All 11 functional Kubernetes security checks
passed in the local development environment.

See [Kubernetes Security](docs/kubernetes-security.md)
for implementation details and limitations.


## Trusted Software Releases

TrustGate integrates cryptographically verifiable
software releases into GitHub Actions.

Capabilities include:

- Automated release security gates
- Hardened container builds
- CycloneDX SBOM generation
- OIDC-based keyless signing
- Sigstore artifact attestations
- Independent provenance verification
- Source commit verification
- SHA-pinned GitHub Actions
- Least-privilege CI permissions

See [Trusted Releases](docs/trusted-releases.md)
for the architecture and security guarantees.


## Centralized Asset Management

TrustGate supports centralized security assessments
across multiple registered applications.

Features include:

- Configuration-driven asset registration
- Application ownership tracking
- Business criticality and exposure
- Automated multi-application assessments
- Independent assessment failure handling
- Consolidated vulnerability reporting
- Organization-wide remediation statistics

```bash
python scripts/manage_assets.py scan
python scripts/manage_assets.py status
```

See [Asset Management](docs/asset-management.md)
for implementation details.


## Security Command Center

TrustGate provides a centralized security dashboard
powered by persistent vulnerability data and
security assessment evidence.

![TrustGate Security Dashboard](docs/screenshots/security-dashboard.png)

### Features

- Organization-wide security analytics
- Multi-application security management
- Interactive vulnerability explorer
- Risk prioritization and historical trends
- Remediation and SLA management
- Kubernetes security evidence
- Portfolio assessment reporting

### Launch

```bash
python dashboard/server.py
```

Open http://localhost:8501/ in your browser.

See [Security Dashboard](docs/security-dashboard.md)
for implementation details.
