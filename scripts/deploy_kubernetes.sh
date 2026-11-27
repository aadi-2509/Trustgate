#!/usr/bin/env bash

set -euo pipefail
umask 077

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

cd "$ROOT"

export PATH="$HOME/.local/bin:$ROOT/.venv/bin:$PATH"
export KUBECONFIG="$ROOT/reports/kubernetes/kubeconfig"

CONTEXT="kind-trustgate"
NAMESPACE="trustgate-demo"
IMAGE="trustgate/order-api:0.1.0"
BASE_TAG="python@sha256:c5ba3deef00c7758561a0f03c26f44f10589263d40e732b8748e0d1f38f6dd89"

kube() {
    kubectl --context "$CONTEXT" "$@"
}

echo "[START] Checking local Kubernetes cluster"

kube get nodes

echo "[START] Applying namespace security"

kube apply -f demo/kubernetes/namespace.yaml

echo "[START] Applying native admission policies"

kube apply -f demo/kubernetes/admission-policy.yaml

echo "[START] Applying RBAC"

kube apply -f demo/kubernetes/rbac.yaml

echo "[START] Checking base image"

if ! docker image inspect "$BASE_TAG" >/dev/null 2>&1; then
    docker pull "$BASE_TAG"
fi

BASE_IMAGE="$(docker image inspect \
    --format '{{if .RepoDigests}}{{index .RepoDigests 0}}{{end}}' \
    "$BASE_TAG")"

if [[ "$BASE_IMAGE" != *@sha256:* ]]; then

    docker pull "$BASE_TAG"

    BASE_IMAGE="$(docker image inspect \
        --format '{{index .RepoDigests 0}}' \
        "$BASE_TAG")"
fi

if [[ "$BASE_IMAGE" != *@sha256:* ]]; then
    echo "[ERROR] Base image digest unavailable"
    exit 2
fi

echo "Base image: $BASE_IMAGE"

echo "[START] Building hardened container"

docker build \
    --build-arg BASE_IMAGE="$BASE_IMAGE" \
    -t "$IMAGE" \
    demo/kubernetes

echo "[START] Loading image into Kubernetes"

kind load docker-image "$IMAGE" --name trustgate

echo "[START] Deploying application"

kube apply -f demo/kubernetes/workload.yaml

kube rollout restart deployment/order-api \
    -n "$NAMESPACE"

kube rollout status deployment/order-api \
    -n "$NAMESPACE" \
    --timeout=180s

mkdir -p reports/kubernetes

{
    echo "Base image: $BASE_IMAGE"
    echo "Application image: $IMAGE"

    docker image inspect \
        --format 'Image ID: {{.Id}}' "$IMAGE"

    echo "Built at: $(date -u -Is)"

} > reports/kubernetes/build-info.txt

echo "[COMPLETE] TrustGate application deployed"

kube get pods,deployments,services \
    -n "$NAMESPACE"
