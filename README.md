# TrustGate

Unified Software Supply Chain Security and
Risk-Based DevSecOps Automation Platform.

## Overview

TrustGate combines established security scanners
with custom repository discovery, scanner orchestration,
finding normalization, vulnerability intelligence
and explainable risk prioritization.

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
- Automatic project discovery
- Five integrated security engines
- Custom Python SAST rules
- Temporary repository snapshots
- Security finding normalization
- SHA-256 finding fingerprints
- Scoped vulnerability deduplication
- Credential redaction
- Scanner execution tracking
- Versioned JSON security reports
- Remediation comparison
- CVE alias extraction
- NVD vulnerability enrichment
- EPSS exploit probability integration
- CISA KEV correlation
- Local intelligence caching
- API rate limiting
- Explainable risk scoring
- Business-context-aware prioritization
- Missing intelligence tracking
- Provisional risk score ranges
- Automated regression tests
- CI/CD-compatible exit codes

## Installation

Requirements:

- Python 3.10 or higher
- Git
- Gitleaks
- Semgrep
- Trivy
- Checkov
- Docker for container demonstrations

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e .
```

External security scanners must be installed
separately and available in PATH.

## Usage

### Unified Repository Scan

```bash
trustgate scan --target ./application --summary
```

### Repository and Container Security

```bash
trustgate scan \
  --target ./application \
  --image application-image.tar \
  --format json
```

### Vulnerability Intelligence and Risk Analysis

```bash
trustgate enrich \
  --target reports/unified-scan.json \
  --asset-criticality high \
  --exposure internet \
  --summary
```

### Export Enriched Security Report

```bash
trustgate enrich \
  --target reports/unified-scan.json \
  --format json \
  > reports/risk-report.json
```

### Individual Security Scanners

```bash
trustgate scan-dependencies --target requirements.txt
trustgate scan-secrets --target ./application
trustgate scan-sast --target ./application
trustgate scan-container --target application-image.tar
trustgate scan-iac --target ./infrastructure
```

### Automated Tests

```bash
python -m unittest discover -s tests -v
```

## Architecture

Repository Discovery
    -> Scanner Orchestration
    -> Security Scanner Adapters
    -> Finding Normalization
    -> Fingerprinting and Deduplication
    -> Consolidated Security Report
    -> Vulnerability Intelligence Enrichment
    -> Explainable Risk Prioritization

## Risk Model

TrustGate combines technical severity,
exploitation intelligence and business context.

Risk scores range from 0 to 100.

| Priority | Score |
| --- | --- |
| P1 Critical | 75-100 |
| P2 High | 55-74.9 |
| P3 Medium | 30-54.9 |
| P4 Low | 0-29.9 |

See docs/risk-model.md for the complete methodology.

## Exit Codes

| Code | Meaning |
| --- | --- |
| 0 | Completed security checks passed |
| 1 | Security findings detected |
| 2 | Scanner or execution error |

Risk enrichment preserves the original scan status.

## Current Limitations

- Intended for trusted repositories.
- Temporary snapshots are not complete sandboxes.
- Dependency scanning supports pinned Python packages.
- Transitive dependency resolution is not implemented.
- Secret scanning does not include Git history.
- SAST uses a limited custom Python ruleset.
- Container scanning requires exported image archives.
- IaC scanning focuses on Terraform.
- Scanner coverage requires further verification.
- Intelligence availability depends on public APIs.
- Missing intelligence produces provisional scores.
- Risk scores are custom heuristics.
- Business context is supplied manually.
- Finding correlation is scoped to affected assets.
- CI/CD merge enforcement is not implemented.
- A passing scan does not guarantee security.

## Roadmap

- Configurable Policy as Code
- Risk-based release enforcement
- Expiring security exceptions
- GitHub Actions security workflows
- Software Bill of Materials
- Artifact signing and provenance
- Automated vulnerability remediation
- Continuous vulnerability monitoring
- Kubernetes security enforcement
- Centralized security dashboard
- Multi-repository integration

## Project Status

Version 0.6.0 - Active development.
