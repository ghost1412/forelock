#!/usr/bin/env bash
# Logic of the "Forelock Anchor" GitHub Action (action.yml). It is a plain
# script so it can be run and tested outside GitHub: all input arrives in
# environment variables.
#
#   INPUT_PATHS, INPUT_GIT_RANGE, INPUT_SERVER, INPUT_LOG_DIR, INPUT_PUBKEY,
#   INPUT_WITNESS_KEYS, INPUT_QUORUM, INPUT_VERSION   the action inputs
#   ACTION_PATH     the action's source tree (to build forelock from source)
#   FORELOCK_REPO   owner/name of the release repository (for downloads)
#   FORELOCK_BIN    optional: use this forelock binary instead of building one
#   PROOF_DIR       optional: where proofs go (default $RUNNER_TEMP/forelock-proofs)
#
# It exits non-zero if anything fails to anchor or to verify. Proofs of the
# files that did succeed are still written, so the artifact upload can run.
set -euo pipefail

if ((BASH_VERSINFO[0] < 4)); then
	echo "::error::forelock-anchor needs bash 4 or newer (use a Linux runner)" >&2
	exit 1
fi
shopt -s globstar nullglob

die() { echo "::error::$*" >&2; exit 1; }

: "${INPUT_PATHS:=}" "${INPUT_GIT_RANGE:=}" "${INPUT_SERVER:=}" "${INPUT_LOG_DIR:=}"
: "${INPUT_PUBKEY:=}" "${INPUT_WITNESS_KEYS:=}" "${INPUT_QUORUM:=0}" "${INPUT_VERSION:=source}"
TMP=${RUNNER_TEMP:-$(mktemp -d)}
PROOF_DIR=${PROOF_DIR:-$TMP/forelock-proofs}

# ---- validate the inputs before doing any work
[[ "$INPUT_QUORUM" =~ ^[0-9]+$ ]] || die "quorum must be a non-negative integer, got '$INPUT_QUORUM'"
[[ -n "$INPUT_PUBKEY" ]] || die "pubkey is required: an unpinned verification only shows a proof is self-consistent"
[[ -n "$INPUT_PATHS" || -n "$INPUT_GIT_RANGE" ]] || die "nothing to do: set paths and/or git-range"
if [[ -n "$INPUT_SERVER" && -n "$INPUT_LOG_DIR" ]]; then
	die "server and log-dir are mutually exclusive"
elif [[ -z "$INPUT_SERVER" && -z "$INPUT_LOG_DIR" ]]; then
	die "set server (the log URL) or log-dir"
fi
if ((INPUT_QUORUM > 0)); then
	[[ -n "$INPUT_SERVER" ]] || die "quorum needs server: witness cosignatures are collected by a served log"
	[[ -n "$INPUT_WITNESS_KEYS" ]] || die "quorum needs witness-keys"
fi

# `forelock anchor` reads the append token from the environment.
if [[ -n "${INPUT_TOKEN:-}" ]]; then export FORELOCK_TOKEN="$INPUT_TOKEN"; fi

# ---- the forelock binary
install_forelock() {
	if [[ -n "${FORELOCK_BIN:-}" ]]; then
		BIN=$(realpath "$FORELOCK_BIN")
		return
	fi
	BIN="$TMP/forelock"
	if [[ "$INPUT_VERSION" == source ]]; then
		[[ -n "${ACTION_PATH:-}" ]] || die "ACTION_PATH is not set"
		echo "Building forelock from source"
		(cd "$ACTION_PATH" && CGO_ENABLED=0 go build -trimpath -o "$BIN" ./cmd/forelock)
		return
	fi
	local os arch name base
	case "$(uname -s)" in Linux) os=linux ;; Darwin) os=darwin ;; *) die "unsupported OS $(uname -s)" ;; esac
	case "$(uname -m)" in x86_64 | amd64) arch=amd64 ;; aarch64 | arm64) arch=arm64 ;; *) die "unsupported architecture $(uname -m)" ;; esac
	[[ -n "${FORELOCK_REPO:-}" ]] || die "FORELOCK_REPO is not set"
	name="forelock_${INPUT_VERSION}_${os}_${arch}"
	base="https://github.com/${FORELOCK_REPO}/releases/download/${INPUT_VERSION}"
	echo "Downloading $name from $base"
	curl -fsSL --retry 3 -o "$TMP/$name" "$base/$name"
	curl -fsSL --retry 3 -o "$TMP/SHA256SUMS" "$base/SHA256SUMS"
	(cd "$TMP" && grep -F " $name" SHA256SUMS | sha256sum -c -) || die "checksum of $name does not match the release's SHA256SUMS"
	mv "$TMP/$name" "$BIN"
	chmod +x "$BIN"
}
install_forelock
"$BIN" version

# ---- keys: a path, or inline PEM text
mkdir -p "$TMP/forelock-keys"
PUBKEY=""
if [[ "$INPUT_PUBKEY" == *"-----BEGIN"* ]]; then
	PUBKEY="$TMP/forelock-keys/log.pub"
	printf '%s\n' "$INPUT_PUBKEY" > "$PUBKEY"
else
	PUBKEY=$INPUT_PUBKEY
	[[ -f "$PUBKEY" ]] || die "pubkey file '$PUBKEY' not found"
fi

WITNESS_KEY_FILES=()
if [[ -n "$INPUT_WITNESS_KEYS" ]]; then
	if [[ "$INPUT_WITNESS_KEYS" == *"-----BEGIN"* ]]; then
		# Inline PEM blocks: write each BEGIN..END block to its own file.
		n=0
		block=""
		while IFS= read -r line || [[ -n "$line" ]]; do
			line=${line%$'\r'}
			if [[ "$line" == *"-----BEGIN"* ]]; then block="$line"$'\n'
			elif [[ -n "$block" ]]; then
				block+="$line"$'\n'
				if [[ "$line" == *"-----END"* ]]; then
					n=$((n + 1))
					printf '%s' "$block" > "$TMP/forelock-keys/witness$n.pub"
					WITNESS_KEY_FILES+=("$TMP/forelock-keys/witness$n.pub")
					block=""
				fi
			fi
		done <<< "$INPUT_WITNESS_KEYS"
	else
		while IFS= read -r line; do
			line=${line//[$'\r\t ']/}
			[[ -z "$line" ]] && continue
			[[ -f "$line" ]] || die "witness key file '$line' not found"
			WITNESS_KEY_FILES+=("$line")
		done <<< "$INPUT_WITNESS_KEYS"
	fi
	((${#WITNESS_KEY_FILES[@]} > 0)) || die "witness-keys did not contain any key"
fi
if ((INPUT_QUORUM > ${#WITNESS_KEY_FILES[@]})); then
	die "quorum $INPUT_QUORUM exceeds the ${#WITNESS_KEY_FILES[@]} witness key(s) given"
fi

# ---- command line pieces shared by every anchor / verify
LOG_ARGS=()
if [[ -n "$INPUT_SERVER" ]]; then LOG_ARGS=(--server "$INPUT_SERVER"); else LOG_ARGS=(--dir "$INPUT_LOG_DIR"); fi
ANCHOR_EXTRA=()
VERIFY_EXTRA=()
if ((INPUT_QUORUM > 0)); then
	ANCHOR_EXTRA=(--wait-witnesses --min-witnesses "$INPUT_QUORUM")
	for k in "${WITNESS_KEY_FILES[@]}"; do VERIFY_EXTRA+=(--witness-key "$k"); done
	VERIFY_EXTRA+=(--quorum "$INPUT_QUORUM")
fi

mkdir -p "$PROOF_DIR"
[[ -n "${GITHUB_OUTPUT:-}" ]] && echo "proof-dir=$PROOF_DIR" >> "$GITHUB_OUTPUT"

failures=0
anchored=0
summary=()

# ---- files
if [[ -n "$INPUT_PATHS" ]]; then
	declare -A seen=()
	files=()
	patterns=()
	while IFS= read -r line; do
		IFS=',' read -ra parts <<< "$line"
		for p in "${parts[@]}"; do
			p=${p#"${p%%[![:space:]]*}"}
			p=${p%"${p##*[![:space:]]}"}
			[[ -n "$p" ]] && patterns+=("$p")
		done
	done <<< "$INPUT_PATHS"
	for pat in "${patterns[@]}"; do
		matches=()
		# Expand the glob without word-splitting paths that contain spaces.
		oldifs=$IFS
		IFS=$'\n'
		# shellcheck disable=SC2206
		matches=($pat)
		IFS=$oldifs
		((${#matches[@]} > 0)) || die "pattern '$pat' matched no files"
		for m in "${matches[@]}"; do
			[[ -f "$m" ]] || continue
			[[ "$m" == *.qproof ]] && continue
			real=$(realpath "$m")
			[[ -n "${seen[$real]:-}" ]] && continue
			seen[$real]=1
			files+=("$m")
		done
	done
	((${#files[@]} > 0)) || die "no files to anchor: the patterns matched only directories or .qproof files"

	for f in "${files[@]}"; do
		rel=${f#./}
		if [[ "$rel" == /* || "$rel" == ..* ]]; then
			rel="external/$(printf '%s' "$(realpath "$f")" | sha256sum | cut -c1-12)-$(basename "$f")"
		fi
		proof="$PROOF_DIR/$rel.qproof"
		mkdir -p "$(dirname "$proof")"
		echo "::group::anchor $f"
		if "$BIN" anchor "$f" "${LOG_ARGS[@]}" --pubkey "$PUBKEY" --out "$proof" --force ${ANCHOR_EXTRA[@]+"${ANCHOR_EXTRA[@]}"} \
			&& "$BIN" verify "$f" "$proof" --pubkey "$PUBKEY" ${VERIFY_EXTRA[@]+"${VERIFY_EXTRA[@]}"}; then
			anchored=$((anchored + 1))
			summary+=("- anchored and verified: \`$f\`")
		else
			failures=$((failures + 1))
			summary+=("- FAILED: \`$f\`")
			echo "::error file=$f::anchoring or verification failed for $f"
		fi
		echo "::endgroup::"
	done
fi

# ---- git commits
if [[ -n "$INPUT_GIT_RANGE" ]]; then
	cdir="$PROOF_DIR/commits"
	echo "::group::anchor git commits $INPUT_GIT_RANGE"
	if "$BIN" anchor --git "$INPUT_GIT_RANGE" --repo . --out-dir "$cdir" "${LOG_ARGS[@]}" --pubkey "$PUBKEY" --force ${ANCHOR_EXTRA[@]+"${ANCHOR_EXTRA[@]}"}; then
		commits=0
		while IFS= read -r c; do
			[[ -z "$c" ]] && continue
			if "$BIN" verify --git "$c" --repo . "$cdir/$c.qproof" --pubkey "$PUBKEY" ${VERIFY_EXTRA[@]+"${VERIFY_EXTRA[@]}"} > /dev/null; then
				commits=$((commits + 1))
			else
				failures=$((failures + 1))
				echo "::error::verification failed for commit $c"
			fi
		done < <(git rev-list "$INPUT_GIT_RANGE")
		anchored=$((anchored + commits))
		summary+=("- anchored and verified $commits commit(s) in \`$INPUT_GIT_RANGE\`")
	else
		failures=$((failures + 1))
		summary+=("- FAILED: commits in \`$INPUT_GIT_RANGE\`")
		echo "::error::anchoring git range $INPUT_GIT_RANGE failed"
	fi
	echo "::endgroup::"
fi

if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
	{
		echo "### Forelock Anchor"
		printf '%s\n' "${summary[@]}"
		((INPUT_QUORUM > 0)) && echo "" && echo "Witness quorum required: $INPUT_QUORUM"
	} >> "$GITHUB_STEP_SUMMARY"
fi

echo "forelock-anchor: $anchored item(s) anchored and verified, $failures failure(s)"
((failures == 0)) || exit 1
