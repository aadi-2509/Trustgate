#!/usr/bin/env bash

set -euo pipefail
umask 077

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

cd "$ROOT"

export PATH="$ROOT/.venv/bin:$HOME/.local/bin:/usr/local/bin:/usr/bin:/bin"

mkdir -p reports/monitoring

TARGET="${1:-reports/monitoring/target}"
ASSET="${2:-order-processing-api}"

exec 9>reports/monitoring/monitor.lock

if ! flock -n 9; then
    echo "[SKIPPED] Another monitoring execution is active"
    exit 0
fi

echo "Monitoring started: $(date -Is)"

trustgate monitor run \
    --asset "$ASSET" \
    --target "$TARGET" \
    --asset-criticality high \
    --exposure internet \
    --nvd-limit 8

echo "Monitoring completed: $(date -Is)"
