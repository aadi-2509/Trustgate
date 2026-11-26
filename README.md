# TrustGate

Software Supply Chain Security and DevSecOps
Automation Platform.

## Overview

TrustGate is a modular developer security platform
that integrates security scanning, custom detection
rules, vulnerability reporting and automated
security decisions.

## Implemented Capabilities

- Software Composition Analysis (SCA)
- Static Application Security Testing (SAST)
- Automated secret detection
- Custom Python security detection rules
- CWE classification
- Vulnerability fingerprinting and deduplication
- Credential redaction
- Controlled scanner configuration
- Versioned JSON security reporting
- Installable command-line interface
- CI/CD-compatible exit codes
- Scanner error handling

## Security Engines

| Engine | Capability |
| --- | --- |
| pip-audit | Dependency vulnerability detection |
| Gitleaks | Secret detection |
| Semgrep | Static application security testing |

## Installation

Requirements:

- Python 3.10 or higher
- Git
- Gitleaks with directory scanning support
- Semgrep CLI using a supported Python environment

Install TrustGate:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e .
```

Gitleaks and Semgrep must be installed separately
and available in PATH.

## Usage

### Dependency Scanning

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

### JSON Security Reporting

```bash
trustgate scan-sast \
  --target /path/to/project \
  --format json
```

## Custom SAST Rules

TrustGate includes custom Python rules for:

- Potential unsafe dynamic code execution
- Potential shell command injection
- Potential unsafe deserialization

Rules are maintained in trustgate/rules/python.yml.

## Exit Codes

| Code | Meaning |
| --- | --- |
| 0 | No findings detected |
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

## Security Design

- Local security rules
- Fail-closed scanner error handling
- Sensitive data minimization
- Credential redaction
- Scanner dependency isolation
- Structured security reporting

## Current Limitations

- Dependency scanning covers explicitly pinned
  Python dependencies only.
- Transitive dependency resolution is not implemented.
- Secret scanning does not include Git history.
- SAST uses a limited custom Python ruleset.
- Detected patterns are not proof of exploitability.
- Scanner exclusions and scan coverage require
  additional validation.
- Untrusted repositories require stronger isolation.
- CI/CD merge enforcement is not yet implemented.
- A successful scan does not guarantee security.

## Roadmap

- Container vulnerability scanning
- Infrastructure as Code security
- Unified multi-scanner execution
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

Version 0.2.0 - Active development.
