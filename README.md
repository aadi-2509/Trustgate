# TrustGate

Open-source Software Supply Chain Security and
DevSecOps Automation Platform.

## Overview

TrustGate is a modular security engineering platform
designed to detect software vulnerabilities, identify
potential credential exposures, and enforce automated
security policies throughout the software development
lifecycle.

## Implemented Features

- Software Composition Analysis (SCA)
- Python dependency vulnerability scanning
- Automated secret detection
- Vulnerability fingerprinting and deduplication
- Controlled scanner configuration
- Sensitive credential redaction
- Modular scanner registry
- Versioned JSON security reports
- Installable command-line interface
- CI/CD-compatible exit codes
- Fail-closed scanner error handling

## Security Engines

| Engine | Security Capability |
| --- | --- |
| pip-audit | Dependency vulnerability scanning |
| Gitleaks | Secret and credential detection |

## Installation

Requirements:

- Python 3.10 or higher
- Git
- Gitleaks with directory scanning support

Gitleaks 8.30.1 is used in the development environment.

Create a virtual environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

Install TrustGate:

```bash
python -m pip install -e .
```

Install Gitleaks separately from its official release
or a compatible package manager.

## Usage

### Dependency Security

```bash
trustgate scan-dependencies --target requirements.txt
```

### Secret Detection

```bash
trustgate scan-secrets --target /path/to/project
```

### JSON Reporting

```bash
trustgate scan-dependencies \
  --target requirements.txt \
  --format json
```

## Exit Codes

| Code | Meaning |
| --- | --- |
| 0 | No security findings detected |
| 1 | Security findings detected |
| 2 | Scanner or execution error |

## Architecture

TrustGate CLI
    -> Scanner Registry
    -> Security Scanner Adapters
    -> Finding Validation
    -> Deduplication
    -> Security Decision
    -> Text or JSON Reporting

## Security Design Principles

- Fail-closed security decisions
- Controlled scanner execution
- Least privilege
- Sensitive data minimization
- Credential redaction
- Modular architecture
- Reproducible security reporting

## Current Limitations

- Dependency scanning currently covers explicitly
  pinned Python dependencies.
- Transitive dependency resolution is not implemented.
- Secret scanning covers directory contents, not
  historical Git commits.
- Secret findings are potential exposures, not
  verified active credentials.
- Secret severity is assigned by the initial policy.
- Scanner configuration hardening requires additional
  validation before scanning untrusted repositories.
- Automated CI/CD merge enforcement is not implemented.
- A successful scan does not guarantee software security.

## Roadmap

- Static Application Security Testing (SAST)
- Container vulnerability scanning
- Infrastructure as Code security
- Unified security findings engine
- Vulnerability intelligence enrichment
- Risk-based vulnerability prioritization
- Policy as Code
- Software Bill of Materials (SBOM)
- Artifact signing and verification
- Reusable GitHub Actions workflows
- Automated vulnerability remediation
- Continuous vulnerability monitoring
- Kubernetes security enforcement
- Centralized security reporting

## Project Status

Active development.
