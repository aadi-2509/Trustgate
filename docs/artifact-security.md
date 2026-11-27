# TrustGate Artifact Security

## Overview

TrustGate generates standardized software component
inventories and cryptographically signed evidence
bundles for exported Docker image archives.

## Technologies

- Syft
- CycloneDX
- Cosign
- Sigstore
- SHA-256
- Asymmetric cryptography

## Software Bill of Materials

Syft examines a Docker image archive and generates
a CycloneDX JSON software component inventory.

The inventory provides visibility into detected
software packages, versions and available metadata.

## Signed Evidence Bundle

Each bundle contains:

- sbom.cdx.json
- manifest.json
- manifest.sig

The manifest records the artifact SHA-256 hash,
SBOM SHA-256 hash, file sizes, creation timestamp
and software component count.

Cosign signs the manifest using a password-protected
private signing key.

## Verification Process

1. Load a trusted public verification key.
2. Verify the signed manifest with Cosign.
3. Calculate the container archive SHA-256 hash.
4. Compare it with the signed artifact hash.
5. Calculate the SBOM SHA-256 hash.
6. Compare it with the signed SBOM hash.
7. Validate the SBOM structure and component count.
8. Return the verification result.

## Key Management

Private signing keys are stored outside the repository.

Private keys and passwords must not be committed
to Git or uploaded as workflow artifacts.

Public verification keys must be obtained from a
trusted source independently of the evidence bundle.

## Usage

### Generate an SBOM

```bash
trustgate artifact sbom \
  --target application-image.tar \
  --output application.cdx.json
```

### Create a Signed Evidence Bundle

```bash
trustgate artifact bundle \
  --target application-image.tar \
  --output reports/application-bundle \
  --key /path/to/private.key
```

### Verify an Evidence Bundle

```bash
trustgate artifact verify \
  --target application-image.tar \
  --bundle reports/application-bundle \
  --public-key /path/to/trusted.pub
```

## Exit Codes

| Code | Meaning |
| --- | --- |
| 0 | Operation completed successfully |
| 1 | Artifact verification rejected |
| 2 | Operation or execution error |

## Security Limitations

The current implementation provides local,
key-based artifact integrity verification.

Transparency log uploading and verification are
disabled for the local demonstration.

A valid signature does not establish that the
artifact is free of vulnerabilities.

The manifest does not attest that the artifact
passed an organizational release policy.

The manifest is not an independently verified
build provenance attestation.

The system does not claim a SLSA assurance level.

The verifier assumes trusted public keys and a
stable local filesystem during verification.

Future improvements include keyless signing,
OIDC-based CI identities, transparency log
verification, build provenance, security policy
attestations and deployment-time enforcement.
