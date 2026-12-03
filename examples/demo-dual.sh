#!/usr/bin/env bash
# Dual signing demo in a throw-away directory: a single-key log that already
# has an anchored file is upgraded to ML-DSA-65 + SLH-DSA-SHAKE-128s dual
# signing without rewriting history; new proofs carry both signatures and can
# be required with --require-both, old ones keep verifying as before.
#
# Usage: examples/demo-dual.sh [path-to-forelock-binary]   (default: ./forelock or forelock in PATH)
# Takes a couple of seconds: each SLH-DSA signature costs ~0.75 s.
set -euo pipefail

FORELOCK=$(realpath "${1:-$(command -v forelock || echo ./forelock)}")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"

echo "== 1. a single-key log with one anchored file (as before)"
"$FORELOCK" log init
echo "Signed before the upgrade." > old.txt
"$FORELOCK" anchor old.txt --pubkey forelock-log/log.pub

echo "== 2. upgrade the log to dual signing; history is not rewritten"
cp forelock-log/checkpoints.jsonl before.jsonl
"$FORELOCK" log upgrade --dual
head -c "$(wc -c < before.jsonl)" forelock-log/checkpoints.jsonl | cmp - before.jsonl

echo "== 3. anchor a new file: the proof carries both signatures (version 3)"
echo "Signed after the upgrade." > new.txt
"$FORELOCK" anchor new.txt --pubkey forelock-log/log.pub --pubkey-slh forelock-log/slh.pub --require-both

echo "== 4. verify, requiring both signatures under pinned keys"
"$FORELOCK" verify new.txt new.txt.qproof --pubkey forelock-log/log.pub --pubkey-slh forelock-log/slh.pub --require-both

echo "== 5. the proof made before the upgrade still verifies, but cannot satisfy --require-both"
"$FORELOCK" verify old.txt old.txt.qproof --pubkey forelock-log/log.pub
if "$FORELOCK" verify old.txt old.txt.qproof --pubkey forelock-log/log.pub --pubkey-slh forelock-log/slh.pub --require-both; then
	echo "BUG: single-signed proof passed --require-both" >&2
	exit 1
fi

echo "== 6. removing the second signature is detected"
python3 - <<'PY'
import json
p = json.load(open("new.txt.qproof"))
p["version"] = 1
p.pop("slh_log_key")
p["checkpoint"].pop("slh_signature")
p["checkpoint"].pop("key_binding")
json.dump(p, open("stripped.qproof", "w"))
PY
if "$FORELOCK" verify new.txt stripped.qproof --pubkey forelock-log/log.pub; then
	echo "BUG: a proof with the second signature removed verified" >&2
	exit 1
fi

echo "== 7. audit the log"
"$FORELOCK" log verify
