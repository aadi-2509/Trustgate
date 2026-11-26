# TrustGate

Software Supply Chain Security and DevSecOps
Automation Platform.

## Overview

TrustGate is a modular developer security platform
designed to integrate security scanning, custom
detection rules, vulnerability management,
remediation analysis and automated security decisions
throughout the software development lifecycle.

## Security Engines

| Engine | Capability |
| --- | --- |
| pip-audit | Dependency vulnerability scanning |
| Gitleaks | Secret detection |
| Semgrep | Static application security testing |
| Trivy | Container vulnerability scanning |
| Checkov | Infrastructure as Code security |

## Implemented Features

- Five integrated security engines
- Custom Python SAST detection rules
- Terraform security assessment
- Vulnerability fingerprinting and deduplication
- Credential redaction
- Structured severity summaries
- Versioned JSON security reporting
- Container remediation comparison
- Generic security finding comparison
- Automated regression tests
- Installable command-line interface
- CI/CD-compatible exit codes
- Scanner error handling

## Installation

Requirements:

- Python 3.10 or higher for TrustGate
- Git
- Gitleaks
- Semgrep
- Trivy
- Checkov
- Docker for container demonstrations

Install TrustGate:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e .
```

Install external scanners separately using their
official installation documentation.

Scanner versions used during development are
recorded in docs/tool-versions.md.

## Usage

### Dependency Vulnerabilities

```bash
trustgate scan-dependencies --target requirements.txt
```

### Secret Detection

```bash
trustgate scan-secrets --target /path/to/project
```

### Static Application Security Testing

```bash
trustgate scan-sast --target /path/to/project
```

### Container Security

```bash
sudo docker image save IMAGE_NAME > image.tar
trustgate scan-container --target image.tar
```

### Infrastructure Security

```bash
trustgate scan-iac --target /path/to/terraform
```

### JSON Reporting

```bash
trustgate scan-iac \
  --target demo/iac/vulnerable \
  --format json
```

### Remediation Comparison

```bash
python scripts/compare_security_reports.py \
  reports/before.json \
  reports/after.json
```

### Automated Regression Tests

```bash
python -m unittest discover -s tests -v
```

## Architecture

TrustGate CLI
    -> Scanner Registry
    -> Security Scanner Adapters
    -> Finding Validation
    -> Deduplication
    -> Severity Summary
    -> Security Decision
    -> Text or JSON Reporting

## Exit Codes

| Code | Meaning |
| --- | --- |
| 0 | No security findings detected |
| 1 | Security findings detected |
| 2 | Scanner or execution error |

## Security Design

- Local security rules
- Fail-closed scanner error handling
- Sensitive data minimization
- Credential redaction
- Scanner dependency isolation
- Structured security findings
- Reduced privileged scanner access
- Report validation
- Automated regression testing

## Demonstrations

The demo directory includes intentionally vulnerable
and hardened security configurations.

These fixtures are intended for controlled security
testing only. Do not deploy vulnerable fixtures.

Terraform demonstrations are scanned statically.
They do not require cloud credentials or deployment.

## Current Limitations

- Dependency scanning covers explicitly pinned
  Python dependencies.
- Transitive dependency resolution is not implemented.
- Secret scanning does not include Git history.
- SAST uses a limited custom Python ruleset.
- Container scanning accepts exported image archives.
- IaC scanning currently focuses on Terraform.
- External Terraform modules are not downloaded.
- Scanner coverage and configuration hardening need
  further validation.
- Severity may be UNKNOWN when scanner data is absent.
- Finding comparisons use initial fingerprints and
  may be affected by resource or file changes.
- Untrusted repositories require stronger isolation.
- CI/CD merge enforcement is not implemented.
- A successful scan does not guarantee software security.

## Roadmap

- Unified multi-scanner execution
- Vulnerability intelligence enrichment
- Risk-based vulnerability prioritization
- Configurable Policy as Code
- Reusable GitHub Actions security workflows
- Software Bill of Materials (SBOM)
- Artifact signing and verification
- Automated vulnerability remediation
- Continuous vulnerability monitoring
- Kubernetes security enforcement
- Centralized security reporting
- Multi-repository integration

## Project Status

Version 0.4.0 - Active development.
