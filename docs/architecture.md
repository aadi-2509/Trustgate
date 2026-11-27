# TrustGate System Architecture

## End-to-End Security Architecture

```mermaid
flowchart TD
    A[Developer Commit] --> B[GitHub Actions]

    B --> C[Security Assessment]

    C --> C1[SCA - pip-audit]
    C --> C2[Secrets - Gitleaks]
    C --> C3[SAST - Semgrep]
    C --> C4[Container - Trivy]
    C --> C5[IaC - Checkov]

    C1 --> D[Unified Findings]
    C2 --> D
    C3 --> D
    C4 --> D
    C5 --> D

    D --> E[Vulnerability Intelligence]
    E --> F[Explainable Risk Scoring]
    F --> G[Policy as Code]

    G --> H{Release Approved?}
    H -->|No| I[Block and Remediate]
    H -->|Yes| J[Trusted Container Build]

    I --> C

    J --> K[CycloneDX SBOM]
    J --> L[Build Provenance]
    K --> M[Artifact Verification]
    L --> M

    M --> N[Exact Artifact Vulnerability Scan]
    N --> O{Security Gate Passed?}

    O -->|No| I
    O -->|Yes| P[Kubernetes Deployment]

    P --> Q[Admission Security and RBAC]
    Q --> R[Runtime Security Verification]

    F --> S[Vulnerability Monitoring]
    S --> T[SQLite Database]
    T --> U[REST API]
    R --> U
    U --> V[Security Command Center]
```

## Architectural Components

### Security Assessment

Integrates software composition analysis, secret
detection, static application security testing,
container scanning and infrastructure security.

### Security Intelligence

Enriches vulnerabilities using available threat
intelligence and produces explainable risk priorities.

### Release Governance

Evaluates configurable security policies and integrates
automated release decisions into GitHub Actions.

### Software Supply Chain

Generates software inventories and verifies
cryptographic build provenance.

### Deployment Security

Independently verifies and scans downloaded build
artifacts before deployment into a local Kubernetes
cluster with admission controls and RBAC.

### Continuous Monitoring

Maintains vulnerability lifecycle records, remediation
deadlines and historical assessment data in SQLite.

### Security Command Center

Provides a read-only graphical interface for
centralized security analytics.

## Trust Boundaries

- GitHub-hosted CI environment
- Local artifact verification environment
- Local Docker and Kubernetes infrastructure
- Local security database
- Localhost dashboard interface

The final container scan and verified deployment
are executed locally, outside GitHub Actions.

Kubernetes admission is not a cryptographic
artifact-verification boundary.

The dashboard is intended for trusted local use
and does not implement production authentication.
