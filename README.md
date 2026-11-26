# TrustGate

Software Supply Chain Security and DevSecOps
Automation Platform.

## Overview

TrustGate is a modular developer security platform
that integrates security scanners, custom detection
rules, vulnerability reporting, remediation analysis
and automated security decisions.

## Implemented Capabilities

- Software Composition Analysis (SCA)
- Static Application Security Testing (SAST)
- Automated secret detection
- Container image vulnerability scanning
- Custom Python security detection rules
- CWE and CVE identification
- Vulnerability fingerprinting and deduplication
- Credential redaction
- Controlled scanner execution
- Severity-based security summaries
- Container remediation comparison
- Versioned JSON reporting
- Installable command-line interface
- CI/CD-compatible exit codes
- Scanner error handling

## Security Engines

| Engine | Capability |
| --- | --- |
| pip-audit | Dependency vulnerability detection |
| Gitleaks | Secret detection |
| Semgrep | Static application security testing |
| Trivy | Container vulnerability scanning |

## Installation

Requirements:

- Python 3.10 or higher
- Git
- Gitleaks with directory scanning support
- Semgrep CLI
- Trivy CLI
- Docker for building demonstration images

Install TrustGate:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e .
```

External security tools must be installed separately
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

### Container Security

Export a locally built container image:

```bash
sudo docker image save IMAGE_NAME > image.tar
```

Scan the exported image:

```bash
trustgate scan-container --target image.tar
```

### JSON Reporting

```bash
trustgate scan-container \
  --target image.tar \
  --format json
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

## Custom SAST Rules

TrustGate includes Python detection rules for:

- Potential unsafe dynamic code execution
- Potential shell command injection
- Potential unsafe deserialization

## Container Security

TrustGate scans exported container image archives
without requiring direct access to the Docker daemon.

The container demonstration includes an intentionally
outdated base image and an updated base image.

Do not deploy the intentionally outdated demo image.

## Remediation Comparison

The project includes a comparison script that measures
changes in severity and vulnerability finding counts
between two container security reports.

## Security Design

- Fail-closed scanner error handling
- Local security rules
- Sensitive data minimization
- Credential redaction
- Scanner dependency isolation
- Structured security reporting
- Reduced privileged scanner access

## Current Limitations

- Dependency scanning covers explicitly pinned
  Python dependencies.
- Transitive dependency resolution is not implemented.
- Secret scanning does not include Git history.
- SAST covers a limited custom Python ruleset.
- Container scanning currently accepts image archives.
- Container scanning covers known package vulnerabilities.
- Container runtime security is not implemented.
- Findings do not automatically prove exploitability.
- Scanner exclusions and coverage require further testing.
- Untrusted targets require stronger isolation.
- Severity is currently based on scanner-provided
  classifications or initial local policy.
- CI/CD merge enforcement is not implemented.
- A successful scan does not guarantee software security.

## Roadmap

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

Version 0.3.0 - Active development.
