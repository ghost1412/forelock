#!/usr/bin/env bash
# End-to-end demo of Q-Day Kit in a throw-away directory: create a log,
# anchor a file, verify it, then show that tampering is detected.
#
# Usage: examples/demo.sh [path-to-qday-binary]   (default: ./qday or qday in PATH)
set -euo pipefail

QDAY=$(realpath "${1:-$(command -v qday || echo ./qday)}")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"

echo "== 1. create a log (generates an ML-DSA-65 key)"
"$QDAY" log init

echo "== 2. anchor a file; only its digests are submitted"
echo "I, Alice, agree to the terms." > contract.txt
"$QDAY" anchor contract.txt --pubkey qday-log/log.pub

echo "== 3. verify offline, pinning the log key"
"$QDAY" verify contract.txt contract.txt.qproof --pubkey qday-log/log.pub

echo "== 4. tamper with the file: verification must fail"
echo "I, Alice, agree to NOTHING." > contract.txt
if "$QDAY" verify contract.txt contract.txt.qproof --pubkey qday-log/log.pub; then
	echo "BUG: tampered file verified" >&2
	exit 1
fi

echo "== 5. audit the log itself"
"$QDAY" log verify
