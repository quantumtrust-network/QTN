#!/bin/sh
# Check that a release tag matches every workspace crate version and the
# synchronized version strings in acme_server.rs and e2e_acme_client.py
# before anything is built or published.
#
# Usage: scripts/check-release-version.sh v0.5.0 (defaults to GITHUB_REF_NAME)

set -eu

TAG="${1:-${GITHUB_REF_NAME:-}}"
TAG="${TAG#refs/tags/}"
VERSION="${TAG#v}"

error() { printf 'Error: %s\n' "$1" >&2; exit 1; }

[ -n "$VERSION" ] || error "Usage: $0 <tag>"

for crate in qtn-zk qtn-core qtn-mpc qtn-cli qtn-node; do
    # `cargo pkgid` ends in `#<version>` or `#<name>@<version>`.
    actual=$(cargo pkgid --offline -p "$crate" 2>/dev/null || cargo pkgid -p "$crate")
    actual="${actual##*[#@]}"
    [ "$actual" = "$VERSION" ] || error "${crate} is ${actual}, but the tag is ${TAG}"
done

if ! grep -Fq "\"version\": \"${VERSION}" crates/qtn-core/src/acme_server.rs; then
    error "crates/qtn-core/src/acme_server.rs does not advertise version ${VERSION}"
fi

if ! grep -Fq "assert \"${VERSION}\" in directory[\"meta\"][\"version\"]" scripts/e2e_acme_client.py; then
    error "scripts/e2e_acme_client.py does not assert version ${VERSION}"
fi

printf 'Release %s matches all workspace crates, acme_server.rs, and e2e_acme_client.py.\n' "$TAG"
