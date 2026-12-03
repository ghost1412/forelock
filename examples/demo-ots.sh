#!/usr/bin/env bash
# Demo of `forelock ots` against a FAKE local calendar (no network, no Bitcoin):
# stamp a checkpoint, see it pending, upgrade it, and verify it with and without
# block data you supply. The "block" is invented by examples/fake-calendar.
#
# Usage: examples/demo-ots.sh [path-to-forelock-binary]   (run from the repository root)
set -euo pipefail

FORELOCK=$(realpath "${1:-$(command -v forelock || echo ./forelock)}")
repo=$(pwd)
work=$(mktemp -d)
cal_pid=
trap '[ -z "$cal_pid" ] || kill "$cal_pid" 2>/dev/null; rm -rf "$work"' EXIT

go build -o "$work/fake-calendar" "$repo/examples/fake-calendar"
cd "$work"

"$work/fake-calendar" --delay 2s --header-out "$work/block.hex" > cal.log &
cal_pid=$!
for _ in $(seq 100); do grep -q listening cal.log && break; sleep 0.1; done
CAL=$(sed -n 's/.*listening on \(http[^ ]*\).*/\1/p' cal.log)

echo "== 1. create a log and anchor a file"
"$FORELOCK" log init > /dev/null
echo "I, Alice, agree to the terms." > contract.txt
"$FORELOCK" anchor contract.txt --pubkey forelock-log/log.pub > /dev/null

echo "== 2. stamp the log's latest checkpoint with OpenTimestamps (fake calendar $CAL)"
"$FORELOCK" ots stamp --calendar "$CAL"
OTS=$(ls ots-anchors/*.ots)

echo "== 3. verify while pending: no time bound is claimed"
"$FORELOCK" ots verify "$OTS" --checkpoint contract.txt.qproof --pubkey forelock-log/log.pub

echo "== 4. upgrade once the calendar has it"
"$FORELOCK" ots upgrade ots-anchors --calendar "$CAL"   # not completed yet: file unchanged
sleep 2.5
"$FORELOCK" ots upgrade ots-anchors --calendar "$CAL"

echo "== 5. verify: the Bitcoin attestation is shown but NOT checked"
"$FORELOCK" ots verify "$OTS" --checkpoint contract.txt.qproof --pubkey forelock-log/log.pub

echo "== 6. verify with the block header you got from your own node (here: the invented one)"
"$FORELOCK" verify contract.txt contract.txt.qproof --pubkey forelock-log/log.pub \
	--ots "$OTS" --block-header-file block.hex

echo "== 7. a header with a different merkle root must fail"
sed 's/^\(.\{72\}\)../\1ff/' block.hex > wrong.hex
if "$FORELOCK" ots verify "$OTS" --checkpoint contract.txt.qproof --block-header-file wrong.hex; then
	echo "BUG: wrong header confirmed" >&2
	exit 1
fi
