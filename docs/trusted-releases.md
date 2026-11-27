# TrustGate Trusted Software Releases

## Overview

TrustGate integrates software supply chain security
into its GitHub Actions release workflow.

Trusted release builds require successful unit tests
and security policy evaluation.

## Release Workflow

1. Execute automated unit tests.
2. Perform security release policy evaluation.
3. Build the hardened container image.
4. Export the container archive.
5. Generate a CycloneDX SBOM.
6. Generate cryptographic build attestations.
7. Upload the release artifacts.
8. Independently verify artifact provenance.

## Security Controls

- SHA-pinned GitHub Actions
- Short-lived OIDC signing identities
- Sigstore-backed artifact attestations
- Least-privilege workflow permissions
- Main branch signing restrictions
- Independent provenance verification
- Source commit identity verification
- Artifact integrity verification
- GitHub-hosted runner identity requirements

## Release Artifacts

- order-api.tar
- order-api.cdx.json

The artifacts are available through GitHub Actions
after a successful trusted release build.

## Limitations

Artifact provenance establishes build identity
and artifact integrity.

It does not guarantee vulnerability-free software.

The existing security gate precedes the image build.
Mandatory scanning of the exact resulting image
remains part of final release integration.

The base image digest is resolved during each build.

Kubernetes deployment of the exact attested archive
is not yet connected to the verification workflow.

This implementation uses GitHub artifact attestations
rather than manually managed private signing keys.

