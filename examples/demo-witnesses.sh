#!/usr/bin/env bash
# End-to-end demo of Forelock with witnesses in a throw-away directory: one log,
# three independent witnesses, an anchored file whose proof is cosigned, and a
# verification that requires 2 of the 3 witnesses.
#
# Usage: examples/demo-witnesses.sh [path-to-forelock-binary]
set -euo pipefail

FORELOCK=$(realpath "${1:-$(command -v forelock || echo ./forelock)}")
work=$(mktemp -d)
pids=()
cleanup() {
	for p in "${pids[@]:-}"; do [ -n "$p" ] && kill "$p" 2>/dev/null || true; done
	wait 2>/dev/null || true
	rm -rf "$work"
}
trap cleanup EXIT
cd "$work"

# start NAME ARGS...: run a server in the background, print its URL.
start() {
	local name=$1
	shift
	"$FORELOCK" "$@" > "$name.out" 2> "$name.err" &
	pids+=($!)
	for _ in $(seq 100); do
		url=$(sed -n 's/.* on \(http:\/\/[^ ]*\)$/\1/p' "$name.out" | head -n 1)
		[ -n "$url" ] && { echo "$url"; return; }
		sleep 0.1
	done
	echo "$name did not start:" >&2
	cat "$name.err" >&2
	exit 1
}

echo "== 1. create a log and three witnesses (each has its own ML-DSA-65 key)"
"$FORELOCK" log init
for i in 1 2 3; do
	"$FORELOCK" witness init --dir "witness$i" --log-pubkey forelock-log/log.pub > /dev/null
done

echo "== 2. run the witnesses and the log"
w1=$(start w1 witness serve --dir witness1 --addr 127.0.0.1:0)
w2=$(start w2 witness serve --dir witness2 --addr 127.0.0.1:0)
w3=$(start w3 witness serve --dir witness3 --addr 127.0.0.1:0)
logurl=$(start log log serve --addr 127.0.0.1:0 --witness "$w1" --witness "$w2" --witness "$w3")
echo "log: $logurl  witnesses: $w1 $w2 $w3"

echo "== 3. anchor a file and wait for the witnesses' cosignatures"
echo "I, Alice, agree to the terms." > contract.txt
"$FORELOCK" anchor contract.txt --server "$logurl" --pubkey forelock-log/log.pub \
	--wait-witnesses --min-witnesses 3

echo "== 4. verify offline: the log key AND at least 2 of the 3 witnesses must check out"
"$FORELOCK" verify contract.txt contract.txt.qproof --pubkey forelock-log/log.pub \
	--witness-key witness1/witness.pub --witness-key witness2/witness.pub --witness-key witness3/witness.pub \
	--quorum 2

echo "== 5. without a quorum the same proof says plainly that witnesses were not required"
"$FORELOCK" verify contract.txt contract.txt.qproof --pubkey forelock-log/log.pub

echo "== 6. a witness you do not trust never counts: this must fail"
"$FORELOCK" witness init --dir stranger --log-pubkey forelock-log/log.pub > /dev/null
if "$FORELOCK" verify contract.txt contract.txt.qproof --pubkey forelock-log/log.pub \
	--witness-key stranger/witness.pub --quorum 1; then
	echo "BUG: untrusted witness satisfied the quorum" >&2
	exit 1
fi
