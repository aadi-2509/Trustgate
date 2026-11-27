# Case Study: Securing a Software Supply Chain

## Business Scenario

A development team needs to release a containerized
application while preventing vulnerable or untrusted
software from reaching Kubernetes.

TrustGate implements automated security assessment,
release policy enforcement, cryptographic verification
and protected application deployment.

## Initial Security Assessment

The original application container used a Debian-based
Python slim image.

Trivy detected:

- 54 HIGH-severity vulnerability findings
- 0 CRITICAL-severity vulnerability findings

Several affected operating system packages had no
available fixed version at assessment time.

Although the container passed cryptographic provenance
verification, TrustGate rejected its deployment.

## Remediation Strategy

An alternative Alpine-based Python image was evaluated
to reduce the operating system package footprint.

Detected operating system packages decreased from
87 to 38.

The initial Alpine image still contained vulnerabilities,
including affected Kerberos libraries.

Available operating system security patches were applied
during container construction.

The approved base image was pinned by SHA-256 digest.

## Verification

The remediated container was rebuilt by GitHub Actions.

TrustGate independently verified:

- Source repository identity
- Source commit identity
- Trusted workflow identity
- Container artifact provenance
- CycloneDX SBOM provenance
- HIGH and CRITICAL vulnerability policy
- Imported Kubernetes node image identity

The exact downloaded container archive was scanned
before deployment.

## Final Results

| Metric | Before | After |
|---|---:|---:|
| HIGH findings | 54 | 0 |
| CRITICAL findings | 0 | 0 |
| Deployment decision | Blocked | Allowed |

All 11 Kubernetes verification checks passed.

The measured reduction in HIGH and CRITICAL findings
was 100 percent for the assessed artifacts.

## Security Engineering Lessons

- Authentic software can still contain vulnerabilities.
- Smaller base images can reduce package exposure.
- Available security patches should be applied and verified.
- Security gates must fail closed when checks cannot finish.
- Software authenticity and vulnerability assessment
  are independent security requirements.
- Least-privilege deployment controls provide defense
  in depth.

## Evidence

- Recorded results: evidence/verified-release.json
- Verified source commit: 3f54980
- GitHub Actions run: 46067510804
- Verification date: November 27, 2026

## Limitations

These results represent a controlled local demonstration
using recorded security intelligence.

Zero detected HIGH and CRITICAL findings does not establish
that the application is free of all vulnerabilities.

Kubernetes admission policies use image-name and tag
restrictions rather than native cryptographic verification.

Artifact verification and the final container vulnerability
gate are enforced by the local deployment script.

This project is a portfolio implementation, not a
production-certified security platform.
