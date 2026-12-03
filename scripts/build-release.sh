#!/usr/bin/env bash
# Cross-compile forelock for linux, darwin and windows (amd64 and arm64) with
# CGO disabled, and write SHA-256 checksums.
#
# Usage: scripts/build-release.sh <version> [output-dir]
#   version     e.g. v0.2.0 (embedded in `forelock version`; used in file names)
#   output-dir  default: dist
#
# Output files: forelock_<version>_<os>_<arch>[.exe] and SHA256SUMS.
set -euo pipefail

version=${1:?usage: scripts/build-release.sh <version> [output-dir]}
out=${2:-dist}
cd "$(dirname "$0")/.."

rm -rf "$out"
mkdir -p "$out"

for os in linux darwin windows; do
	for arch in amd64 arm64; do
		name="forelock_${version}_${os}_${arch}"
		[ "$os" = windows ] && name="$name.exe"
		echo "building $name"
		CGO_ENABLED=0 GOOS=$os GOARCH=$arch \
			go build -trimpath -ldflags "-s -w -X main.version=$version" -o "$out/$name" ./cmd/forelock
	done
done

(cd "$out" && sha256sum forelock_* > SHA256SUMS && sha256sum -c SHA256SUMS)
