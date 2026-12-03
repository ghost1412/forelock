#!/usr/bin/env bash
# End-to-end demo of Forelock in a throw-away directory: create a log,
# anchor a file, verify it, then show that tampering is detected.
#
# Usage: examples/demo.sh [path-to-forelock-binary]   (default: ./forelock or forelock in PATH)
set -euo pipefail

FORELOCK=$(realpath "${1:-$(command -v forelock || echo ./forelock)}")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"

echo "== 1. create a log (generates an ML-DSA-65 key)"
"$FORELOCK" log init

echo "== 2. anchor a file; only its digests are submitted"
echo "I, Alice, agree to the terms." > contract.txt
"$FORELOCK" anchor contract.txt --pubkey forelock-log/log.pub

echo "== 3. verify offline, pinning the log key"
"$FORELOCK" verify contract.txt contract.txt.qproof --pubkey forelock-log/log.pub

echo "== 4. tamper with the file: verification must fail"
echo "I, Alice, agree to NOTHING." > contract.txt
if "$FORELOCK" verify contract.txt contract.txt.qproof --pubkey forelock-log/log.pub; then
	echo "BUG: tampered file verified" >&2
	exit 1
fi

echo "== 5. audit the log itself"
"$FORELOCK" log verify
