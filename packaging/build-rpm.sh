#!/usr/bin/env bash
# Build the synaptics-0081-fprintd RPM in a throwaway Fedora container.
#   ./packaging/build-rpm.sh [fedora-release]     (default: this system's release)
# Result: packaging/dist/synaptics-0081-fprintd-*.noarch.rpm
# The RPM contains data extracted from Lenovo's driver: keep it to yourself.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(dirname "$HERE")"
RELEASE="${1:-$(rpm -E %fedora)}"

for f in blobs_81.py blobs_0c6d.py enclave_0c6d.py; do
    [[ -f "$REPO/$f" ]] || { echo "missing $REPO/$f (extracted driver data)" >&2; exit 1; }
done

STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT
mkdir -p "$STAGE/src" "$STAGE/out"
cp -p "$REPO"/{synaptics_0081_core.py,synaptics_0081_fprintd.py,synaptics_0081_setup.py} \
      "$REPO"/{blobs_81.py,blobs_0c6d.py,enclave_0c6d.py,LICENSE,README.md} \
      "$HERE"/{50-synaptics-0081.conf,synaptics-0081-setup,synaptics-0081-fprintd.spec} "$STAGE/src/"

podman run --rm -v "$STAGE":/build:Z "registry.fedoraproject.org/fedora:$RELEASE" bash -c '
    set -e
    dnf -y -q install rpm-build systemd-rpm-macros >/dev/null
    rpmbuild -bb --define "_sourcedir /build/src" --define "_rpmdir /build/out" \
             --define "_builddir /tmp/b" /build/src/synaptics-0081-fprintd.spec 2>&1 | grep -E "^(Wrote|error|warning)" || true
'

mkdir -p "$HERE/dist"
cp "$STAGE"/out/noarch/*.rpm "$HERE/dist/"
ls -l "$HERE"/dist/*.rpm
