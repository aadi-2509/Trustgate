#!/usr/bin/env bash

set -euo pipefail

MODE="${1:-standard}"

case "$MODE" in
    standard|full) ;;
    *) echo "Invalid installation mode"; exit 2 ;;
esac

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

source "$ROOT/scripts/ci-tool-versions.env"

TOOLS="${RUNNER_TEMP:?RUNNER_TEMP is required}/trustgate-tools"

mkdir -p "$TOOLS"

python -m venv "$TOOLS/trustgate"

"$TOOLS/trustgate/bin/python" -m pip install \
    -e "$ROOT" \
    "pip-audit==$PIP_AUDIT_VERSION" \
    "packaging==$PACKAGING_VERSION"

python -m venv "$TOOLS/semgrep"

"$TOOLS/semgrep/bin/python" -m pip install \
    "semgrep==$SEMGREP_VERSION"

python -m venv "$TOOLS/checkov"

"$TOOLS/checkov/bin/python" -m pip install \
    "checkov==$CHECKOV_VERSION"

ln -sfn \
    "$TOOLS/semgrep/bin/semgrep" \
    "$TOOLS/trustgate/bin/semgrep"

ln -sfn \
    "$TOOLS/checkov/bin/checkov" \
    "$TOOLS/trustgate/bin/checkov"

DOWNLOAD="$(mktemp -d)"

trap 'rm -rf "$DOWNLOAD"' EXIT

install_binary() {

    local binary="$1"
    local url="$2"
    local archive="$3"
    local checksums="$4"

    local work="$DOWNLOAD/$binary"

    mkdir -p "$work"

    (
        cd "$work"

        curl -fsSL --retry 3 \
            "$url/$archive" \
            -o "$archive"

        curl -fsSL --retry 3 \
            "$url/$checksums" \
            -o "$checksums"

        awk -v file="$archive" \
            '$2 == file || $2 == "*" file' \
            "$checksums" > selected.sha256

        test -s selected.sha256

        sha256sum -c selected.sha256

        tar -xzf "$archive" "$binary"

        install -m 755 "$binary" \
            "$TOOLS/trustgate/bin/$binary"
    )
}

install_binary \
    gitleaks \
    "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}" \
    "gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz" \
    "gitleaks_${GITLEAKS_VERSION}_checksums.txt"

if [[ "$MODE" == "full" ]]; then

    install_binary \
        trivy \
        "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}" \
        "trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz" \
        "trivy_${TRIVY_VERSION}_checksums.txt"

fi

export PATH="$TOOLS/trustgate/bin:$PATH"

echo "Installed security tool versions:"

python --version
pip-audit --version
gitleaks version
semgrep --version
checkov --version

if [[ "$MODE" == "full" ]]; then
    trivy --version
fi

python -m pip check

printf '%s\n' "$TOOLS/trustgate/bin" \
    >> "${GITHUB_PATH:?GITHUB_PATH is required}"

echo "TrustGate CI scanner installation completed."
