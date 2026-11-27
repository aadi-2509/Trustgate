#!/usr/bin/env bash

set -euo pipefail
umask 077

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

cd "$ROOT"

export PATH="$HOME/.local/bin:$ROOT/.venv/bin:$PATH"
export KUBECONFIG="$ROOT/reports/kubernetes/kubeconfig"

REPO="aadi-2509/Trustgate"
CONTEXT="kind-trustgate"
NAMESPACE="trustgate-demo"
IMAGE="trustgate/order-api:0.1.0"

kube() {
    kubectl --context "$CONTEXT" "$@"
}

echo "===================================================="
echo "TRUSTGATE VERIFIED RELEASE DEPLOYMENT"
echo "===================================================="

for tool in gh docker kind kubectl trivy python
do
    command -v "$tool" >/dev/null || {
        echo "[ERROR] Required tool unavailable: $tool"
        exit 2
    }
done

SHA="$(git rev-parse HEAD)"

echo "[START] Selecting trusted CI build"
echo "Source commit: $SHA"

RUN_ID="$(gh run list \
    --repo "$REPO" \
    --workflow trustgate-ci.yml \
    --branch main \
    --event push \
    --status success \
    --commit "$SHA" \
    --limit 1 \
    --json databaseId \
    --jq '.[0].databaseId // empty')"

if [[ -z "$RUN_ID" ]]; then
    echo "[BLOCKED] No successful CI run for current commit"
    exit 2
fi

mkdir -p reports/trusted-release

WORK="$(mktemp -d "$ROOT/reports/trusted-release/run-XXXXXX")"

echo "Workflow run: $RUN_ID"
echo "Evidence directory: $WORK"

gh run view "$RUN_ID" \
    --repo "$REPO" \
    --json headSha,headBranch,event,conclusion,jobs \
    > "$WORK/workflow.json"

python - "$WORK/workflow.json" "$SHA" <<'PY'
import json
import sys

from pathlib import Path

data = json.loads(Path(sys.argv[1]).read_text())
expected_sha = sys.argv[2]

if (
    data["headSha"] != expected_sha
    or data["headBranch"] != "main"
    or data["event"] != "push"
    or data["conclusion"] != "success"
):
    raise SystemExit("[BLOCKED] Unexpected CI run identity")

jobs = {
    job["name"]: job["conclusion"]
    for job in data["jobs"]
}

for name in (
    "unit-tests",
    "release-gate",
    "trusted-build",
    "verify-provenance",
):
    if jobs.get(name) != "success":
        raise SystemExit(
            f"[BLOCKED] CI job did not pass: {name}"
        )

    print(f"[PASS] {name}")
PY

echo "[START] Downloading trusted release"

gh run download "$RUN_ID" \
    --repo "$REPO" \
    --name trustgate-trusted-release \
    --dir "$WORK"

ARCHIVE="$WORK/order-api.tar"
SBOM="$WORK/order-api.cdx.json"

test -s "$ARCHIVE"
test -s "$SBOM"

echo "[START] Verifying cryptographic attestations"

for artifact in "$ARCHIVE" "$SBOM"
do
    gh attestation verify "$artifact" \
        --repo "$REPO" \
        --signer-workflow "$REPO/.github/workflows/trustgate-ci.yml" \
        --source-ref refs/heads/main \
        --source-digest "$SHA" \
        --deny-self-hosted-runners

    echo "[PASS] Verified $(basename "$artifact")"
done

sha256sum "$ARCHIVE" "$SBOM" \
    > "$WORK/checksums.txt"

echo "[START] Scanning exact verified container"

if ! trivy image --timeout 20m \
    --input "$ARCHIVE" \
    --scanners vuln \
    --severity HIGH,CRITICAL \
    --ignorefile /dev/null \
    --format json \
    --output "$WORK/container-security.json" \
    --exit-code 1
then
    echo "[BLOCKED] Vulnerability gate failed or scan incomplete"
    echo "Inspect evidence in: $WORK"
    exit 1
fi

echo "[PASS] Container vulnerability gate"

EXPECTED_ID="$(python - "$ARCHIVE" "$IMAGE" <<'PY'
import hashlib
import json
import sys
import tarfile

with tarfile.open(sys.argv[1], "r:*") as archive:

    manifest = json.load(
        archive.extractfile("manifest.json")
    )

    matches = [
        item for item in manifest
        if sys.argv[2] in (item.get("RepoTags") or [])
    ]

    if len(matches) != 1:
        raise SystemExit(
            "[BLOCKED] Unexpected container archive"
        )

    config = archive.extractfile(
        matches[0]["Config"]
    ).read()

    print("sha256:" + hashlib.sha256(config).hexdigest())
PY
)"

echo "[START] Loading verified container archive"

docker load --input "$ARCHIVE"

ACTUAL_ID="$(docker image inspect \
    --format '{{.Id}}' "$IMAGE")"

if [[ "$ACTUAL_ID" != "$EXPECTED_ID" ]]; then
    echo "[BLOCKED] Container identity mismatch"
    exit 2
fi

echo "[PASS] Docker image identity verified"

kind load docker-image "$IMAGE" --name trustgate

NODE_ID="$(docker exec trustgate-control-plane \
    crictl inspecti "docker.io/$IMAGE" | \
    python -c 'import json,sys; print(json.load(sys.stdin)["status"]["id"])')"

if [[ "$NODE_ID" != "$EXPECTED_ID" ]]; then
    echo "[BLOCKED] Kubernetes node image identity mismatch"
    exit 2
fi

echo "[PASS] Kubernetes node image identity verified"

echo "[START] Applying deployment security controls"

kube apply -f demo/kubernetes/namespace.yaml

kube apply -f demo/kubernetes/admission-policy.yaml

kube apply -f demo/kubernetes/rbac.yaml

echo "[START] Deploying verified application"

kube apply -f demo/kubernetes/workload.yaml

kube rollout restart deployment/order-api \
    -n "$NAMESPACE"

kube rollout status deployment/order-api \
    -n "$NAMESPACE" \
    --timeout=180s

echo "[START] Verifying runtime security"

python scripts/verify_kubernetes.py

python - "$WORK" "$SHA" "$RUN_ID" "$EXPECTED_ID" <<'PY'
import hashlib
import json
import sys

from datetime import datetime, timezone
from pathlib import Path

work = Path(sys.argv[1])

def digest(path):
    with path.open("rb") as handle:
        return hashlib.file_digest(
            handle, "sha256"
        ).hexdigest()

verification = json.loads(
    Path(
        "reports/kubernetes/verification.json"
    ).read_text()
)

report = {
    "platform": "TrustGate",
    "operation": "verified-release-deployment",
    "status": "passed",
    "verified_at": datetime.now(
        timezone.utc
    ).isoformat(),
    "source_commit": sys.argv[2],
    "workflow_run": sys.argv[3],
    "image_id": sys.argv[4],
    "archive_sha256": digest(
        work / "order-api.tar"
    ),
    "sbom_sha256": digest(
        work / "order-api.cdx.json"
    ),
    "provenance_verified": True,
    "container_gate_passed": True,
    "deployment_completed": True,
    "kubernetes_checks": verification["total_checks"],
}

output = work / "release-evidence.json"

output.write_text(
    json.dumps(report, indent=2) + "\n"
)

print(json.dumps(report, indent=2))
PY

echo "===================================================="
echo "[COMPLETE] TRUSTED RELEASE DEPLOYED"
echo "Evidence: $WORK/release-evidence.json"
echo "===================================================="
