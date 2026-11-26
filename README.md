# TrustGate

Unified Software Supply Chain Security and DevSecOps
Automation Platform.

## Overview

TrustGate is a modular developer security platform
designed to detect software vulnerabilities, identify
potential credential exposures, assess infrastructure
configurations, and automate software security decisions.

TrustGate combines established security scanners with
custom repository discovery, scanner orchestration,
finding normalization, fingerprinting, remediation
analysis, and centralized reporting.

## Security Engines

| Engine | Capability |
| --- | --- |
| pip-audit | Software Composition Analysis |
| Gitleaks | Secret and credential detection |
| Semgrep | Static Application Security Testing |
| Trivy | Container vulnerability scanning |
| Checkov | Terraform security assessment |

## Implemented Features

- Unified repository security scanning
- Automatic repository discovery
- Context-aware scanner selection
- Five integrated security scanning engines
- Custom Python SAST rules
- Temporary repository snapshots
- Dependency declaration validation
- File and repository resource limits
- Security finding normalization
- SHA-256 finding fingerprints
- Scoped vulnerability deduplication
- Credential data minimization
- Scanner execution tracking
- Severity and category summaries
- Versioned JSON security reports
- Remediation comparison
- Automated regression tests
- Installable command-line interface
- CI/CD-compatible security exit codes

## Installation

Requirements:

- Python 3.10 or higher for TrustGate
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

External scanners must be installed separately
and available in PATH.

## Usage

### Unified Repository Scan

```bash
trustgate scan --target ./application --summary
```

### Repository and Container Scan

```bash
trustgate scan \
  --target ./application \
  --image application-image.tar \
  --summary
```

### Consolidated JSON Report

```bash
trustgate scan \
  --target ./application \
  --format json
```

### Individual Security Scanners

```bash
trustgate scan-dependencies --target requirements.txt
trustgate scan-secrets --target ./application
trustgate scan-sast --target ./application
trustgate scan-iac --target ./infrastructure
trustgate scan-container --target application-image.tar
```

### Generate a Demonstration Repository

```bash
DEMO=$(python scripts/create_demo_repository.py)
trustgate scan --target "$DEMO" --summary
```

Demonstration files are intentionally insecure and
must not be executed or deployed.

### Automated Tests

```bash
python -m unittest discover -s tests -v
```

## Architecture

Repository Input
    -> Repository Discovery
    -> Temporary Snapshot
    -> Scanner Orchestration
    -> Scanner Adapters
    -> Finding Normalization
    -> Scoped Fingerprinting and Deduplication
    -> Consolidated Security Report
    -> Security Decision

## Scanner Execution States

| State | Meaning |
| --- | --- |
| passed | Completed without detected findings |
| blocked | Completed with security findings |
| error | Scanner execution was unsuccessful |
| not_applicable | Relevant input files were not discovered |
| not_run | Optional scan input was not supplied |

## Exit Codes

| Code | Meaning |
| --- | --- |
| 0 | Completed checks reported no findings |
| 1 | Security findings detected |
| 2 | Security assessment incomplete or failed |

## Security Design

TrustGate uses controlled scanner execution,
temporary repository snapshots, credential
redaction, finding validation, bounded execution,
and explicit scanner error reporting.

A scanner error prevents an overall passing
security decision.

## Current Limitations

- Intended for repositories owned or trusted by the user.
- Temporary snapshots are not complete security sandboxes.
- Dependency scanning supports pinned Python requirements.
- Transitive dependency resolution is not implemented.
- Unsupported dependency declarations are rejected by the
  unified engine.
- Secret scanning does not include historical Git commits.
- SAST uses a limited custom Python ruleset.
- IaC scanning currently focuses on Terraform .tf files.
- Container scanning requires an exported image archive.
- Scanner coverage and built-in exclusions require
  additional verification.
- Finding fingerprints can change with source locations.
- Cross-scanner CVE alias correlation is not implemented.
- Skipped scanners and excluded files are not assessed.
- Severity remains UNKNOWN when reliable data is absent.
- CI/CD merge enforcement is not implemented.
- A successful scan does not guarantee software security.

## Roadmap

- CVE and CVSS intelligence enrichment
- EPSS exploit probability integration
- CISA Known Exploited Vulnerabilities integration
- Custom risk prioritization
- Configurable Policy as Code
- Expiring security exceptions
- Reusable GitHub Actions workflows
- Software Bill of Materials
- Artifact signing and provenance
- Automated vulnerability remediation
- Continuous vulnerability monitoring
- Kubernetes security enforcement
- Centralized security dashboard
- Multi-repository integration

## Project Status

Version 0.5.0 - Active development.
