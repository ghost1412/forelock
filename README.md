# Forelock

**Every RSA signature ever made will become forgeable. Prove yours are real, before Q-Day.**

Forelock is an open-source toolkit for the day RSA and elliptic-curve
signatures stop meaning anything. Its first module, **`anchor`**, produces
evidence that a file, a detached signature or a git commit **already existed
before Q-Day**, evidence that does not depend on RSA or ECC and that anyone can
check offline.

> There is no public Forelock log and no independent witness network yet. To
> use Forelock you run your own log (`forelock log serve`) and, ideally, find
> independent parties to run witnesses; see [docs/witnesses.md](docs/witnesses.md).
>
> Status: Phase 2 (witnesses, canary, GitHub Action), unaudited. Do not use it
> as your only evidence in a legal setting. Read the
> [threat model](docs/threat-model.md) and the
> [production readiness gaps](docs/production-readiness.md) first. Parts of the code and
> documentation were written with an AI assistant. See [Roadmap](#roadmap).

## What it is

* `forelock anchor` hashes an artifact **locally** (SHA-256 and SHA3-256) and
  submits only the digests to an append-only Merkle transparency log.
* The log signs checkpoints (tree size, root hash, timestamp) with **ML-DSA-65**
  (FIPS 204), a post-quantum signature scheme (optionally also with SLH-DSA, below).
* You get a self-contained `.qproof` file: the entry, a Merkle inclusion proof
  and the signed checkpoint.
* `forelock verify` checks it **fully offline**: recompute the digests from your
  file, recompute the leaf, check the inclusion proof and the post-quantum
  signature, and compare the signer against a log key you trust.
* **Witnesses** (independent parties with their own ML-DSA-65 keys) cosign the
  log's checkpoints only if each one provably extends the last, so the log
  operator alone can no longer show two histories or make the *witnessed* time
  earlier than it was (the log's own timestamp is still its claim: rely on the
  "witnessed no later than" line, see the threat model). A
  proof can carry their cosignatures and `verify` can require K trusted
  witnesses.
* **Dual signing** (optional): a log can sign every checkpoint with ML-DSA-65
  *and* SLH-DSA-SHAKE-128s (FIPS 205, hash based), so a checkpoint stays authentic
  as long as either scheme holds. Existing logs can be upgraded without rewriting
  history.
* The **canary** is a signed public status feed about whether RSA and ECC are
  still considered safe, built from human-curated public signals.

## Why hash-based evidence plus post-quantum signatures

When RSA or ECC falls, anything whose integrity rests on them can be forged
after the fact, including old signatures and timestamps issued by classic
timestamp authorities. Forelock relies only on primitives that are not broken
by a quantum computer:

* **Hash functions** (SHA-256, SHA3-256) bind the artifact to the log. Both are
  recorded, so evidence survives the weakening of either, and can be renewed by
  re-anchoring.
* **ML-DSA-65** signs the log's checkpoints, never RSA or ECDSA.
* **A Merkle log (RFC 6962)** makes the record append-only and independently
  checkable, with small proofs.

Anchoring *now* is the point: a signature anchored today is dated by evidence
that stays trustworthy after Q-Day, while a signature first shown the day
after cannot be told from a forgery.

## Install

**Download a release** (no Go needed). Get the file for your system and
`SHA256SUMS` from the [latest release](https://github.com/ghost1412/forelock/releases):

| System | File |
|---|---|
| Windows, 64-bit Intel/AMD (most PCs) | `forelock_<version>_windows_amd64.exe` |
| Windows on ARM | `forelock_<version>_windows_arm64.exe` |
| macOS, Apple Silicon (M1 and later) | `forelock_<version>_darwin_arm64` |
| macOS, Intel | `forelock_<version>_darwin_amd64` |
| Linux, Intel/AMD | `forelock_<version>_linux_amd64` |
| Linux, ARM | `forelock_<version>_linux_arm64` |

Check the download against the published checksum before running it. The
binaries are not code-signed, so Windows SmartScreen may warn about an unknown
publisher; the checksum is how you confirm the file is the one that was built.

```sh
# Linux and macOS (use `shasum -a 256` on macOS)
sha256sum -c SHA256SUMS --ignore-missing
chmod +x forelock_*_linux_amd64 && ./forelock_*_linux_amd64 version
```

```powershell
# Windows PowerShell: compare this value with the matching line in SHA256SUMS
Get-FileHash .\forelock_<version>_windows_amd64.exe -Algorithm SHA256
.\forelock_<version>_windows_amd64.exe version
```

The release is a pre-release (`v0.1.0-rc.1`): unaudited, see the
[threat model](docs/threat-model.md).

**Or build from source** with Go 1.25 or later:

```sh
go install github.com/ghost1412/forelock/cmd/forelock@latest
```

## 30-second quickstart

You need Go 1.25 or later (the CIRCL dependency requires it).

On Windows, private key files are not protected by file modes; see
[Private key files on Windows](docs/threat-model.md#private-key-files-on-windows).

```sh
# Build the single binary
go build -o forelock ./cmd/forelock

# 1. Create a log. This generates an ML-DSA-65 key in ./forelock-log
./forelock log init

# 2. Anchor a file. Only its digests are submitted; this writes contract.txt.qproof
echo "I, Alice, agree to the terms." > contract.txt
./forelock anchor contract.txt --pubkey forelock-log/log.pub

# 3. Verify, fully offline, pinning the log key
./forelock verify contract.txt contract.txt.qproof --pubkey forelock-log/log.pub
# VALID: contract.txt is covered by this proof ...

# 4. Tamper with the file: verification fails with a non-zero exit status
echo "I, Alice, agree to NOTHING." > forged.txt
./forelock verify forged.txt contract.txt.qproof --pubkey forelock-log/log.pub
# FAILED: artifact does not match the proof: ...

# 5. Audit the log itself: rebuild the tree, check every checkpoint and its consistency
./forelock log verify
```

`examples/demo.sh` runs this sequence in a temporary directory. On Windows, `examples\demo.ps1`
runs a log and a witness with tokens, anchors a file, verifies it and shows a
changed file failing; its witness is yours, so it demonstrates the mechanics, not
independent witnessing.

Always pass `--pubkey`. Without it `forelock verify` still exits 0 after printing
`VALID ... NOT PINNED`, so a script must pass it. Without it `forelock verify` can only use the public key
embedded in the proof file, which an attacker can forge along with everything
else, and it says so loudly. Publish your `log.pub` (or at least its
fingerprint) where verifiers can find it independently of the proofs.

### Witnesses: don't trust the log operator alone

A single log operator controls the log's key and clock. Add independent
witnesses and require a quorum of them when you verify (this runs a log and
three witnesses on localhost; `examples/demo-witnesses.sh` does the same in one
script):

```sh
# A log (from the quickstart above) and three witnesses, each with its own key
for i in 1 2 3; do ./forelock witness init --dir witness$i --log-pubkey forelock-log/log.pub; done
./forelock witness serve --dir witness1 --addr 127.0.0.1:8081 &
./forelock witness serve --dir witness2 --addr 127.0.0.1:8082 &
./forelock witness serve --dir witness3 --addr 127.0.0.1:8083 &
./forelock log serve --addr 127.0.0.1:8080 \
    --witness http://127.0.0.1:8081 --witness http://127.0.0.1:8082 --witness http://127.0.0.1:8083 &

# Anchor through the server and wait for the cosignatures to go into the proof
echo "I, Bob, agree too." > witnessed.txt
./forelock anchor witnessed.txt --server http://127.0.0.1:8080 --pubkey forelock-log/log.pub \
    --wait-witnesses --min-witnesses 3

# Verify: the log key AND at least 2 of the 3 trusted witnesses must check out
./forelock verify witnessed.txt witnessed.txt.qproof --pubkey forelock-log/log.pub \
    --witness-key witness1/witness.pub --witness-key witness2/witness.pub --witness-key witness3/witness.pub \
    --quorum 2
# witnesses:   WITNESSED: 3 trusted witness(es) cosigned (quorum 2 met)
# witnessed no later than: ... (the time by which 2 independent witness(es) had seen this checkpoint)

# Without --quorum, the same proof says so plainly
./forelock verify witnessed.txt witnessed.txt.qproof --pubkey forelock-log/log.pub
# witnesses:   NOT WITNESSED: witnesses not required (3 cosignature(s) in the proof were not checked ...)

kill %1 %2 %3 %4        # stop the servers
```

A witness refuses to cosign anything inconsistent with what it signed before,
so a log that backdates or forks its history is caught; see
[docs/witnesses.md](docs/witnesses.md) for the protocol, what a quorum does and
does not give you, and how to run a witness.

Proofs without witnesses (proof format version 1, everything from the first
release) keep verifying unchanged.

### Dual signing: ML-DSA-65 plus SLH-DSA

ML-DSA is lattice based. If lattice schemes were ever weakened, checkpoint
signatures made only with it would stop being trustworthy. SLH-DSA-SHAKE-128s
depends only on a hash function, so a checkpoint signed with **both** keeps its
authenticity as long as either scheme holds. It does not fix the single-operator
trust gap, backdating or key compromise; see the
[threat model](docs/threat-model.md).

```sh
# A new log with both keys (also writes forelock-log/slh.key, mode 0600, and slh.pub)
./forelock log init --dual
./forelock anchor contract.txt --pubkey forelock-log/log.pub --pubkey-slh forelock-log/slh.pub --require-both
./forelock verify contract.txt contract.txt.qproof --pubkey forelock-log/log.pub --pubkey-slh forelock-log/slh.pub --require-both
# (fingerprints below are examples; yours differ)
# signature 1: ML-DSA-65 VERIFIED (key 620b20cba6b81294, PINNED)
# signature 2: SLH-DSA-SHAKE-128s VERIFIED (key 8910b2bfa841244a, PINNED: matches forelock-log/slh.pub)
# dual-signed: BOTH signatures verified under pinned keys (forging the checkpoint would need breaking BOTH schemes)

# An existing single-key log: upgrade it. History is not rewritten; the old
# checkpoints and proofs stay ML-DSA only, new checkpoints carry both signatures.
./forelock log upgrade --dual
```

Without `--require-both`, `verify` checks the second signature when the proof has
one (against `--pubkey-slh` if given, else against the key embedded in the proof,
reported as NOT PINNED) and prints which signatures were verified and which keys
were pinned. With `--require-both`, it fails unless the proof carries both
signatures and both verify under keys you pinned; a proof made before an upgrade is
valid single-signed evidence and fails only that flag. Publish `slh.pub` (or its
fingerprint) next to `log.pub`.

Cost: signing a dual checkpoint takes about 0.75 s (one per batch of entries) and a
proof is about 11 KB bigger (7.7 KB single-signed, 18.6 KB dual-signed with embedded
keys); verification adds under a millisecond. Proof format version 3, the exact
signed bytes and the parameter-set rationale are in
[docs/proof-format.md](docs/proof-format.md) section 14.
`examples/demo-dual.sh` runs the upgrade flow in a temporary directory. Witnesses
work with dual-signed logs unchanged; dual signing of witness cosignatures and of
the canary feed is not implemented.

### Detached signatures (RSA, ECDSA, PGP, ...)

```sh
echo "release payload" > release.tar.gz
echo "stand-in for a real signature" > release.tar.gz.sig   # use your real .sig / .asc

./forelock anchor --sig release.tar.gz.sig --data release.tar.gz --pubkey forelock-log/log.pub
./forelock verify --sig release.tar.gz.sig --data release.tar.gz release.tar.gz.sig.qproof --pubkey forelock-log/log.pub
```

The signature and the data it covers are anchored together, both with both
digests. The signature is treated as opaque bytes: `forelock` does not check it, so
verify it with its own tooling before anchoring.

### Git commits

```sh
# Anchor every commit reachable from HEAD (any `git rev-list` range works, e.g. v1.0..HEAD)
./forelock anchor --git HEAD --repo . --out-dir qproofs --pubkey forelock-log/log.pub

# Verify one commit against its proof
./forelock verify --git HEAD --repo . qproofs/$(git rev-parse HEAD).qproof --pubkey forelock-log/log.pub
```

Each commit's raw object, including its GPG, SSH or X.509 signature when
present, is hashed and logged.

### Run a log server

```sh
./forelock log serve --addr 127.0.0.1:8080          # POST /v1/entries, GET /v1/checkpoint, ...
./forelock anchor contract.txt --server http://127.0.0.1:8080 --pubkey forelock-log/log.pub --force
```

Reading is public. To restrict who can append, give the server a file of tokens,
one per line (long random strings, for example from `openssl rand -hex 32`):

```sh
./forelock log serve --addr 0.0.0.0:8080 --token-file tokens.txt
FORELOCK_TOKEN=<token> ./forelock anchor contract.txt --server http://HOST:8080 --pubkey forelock-log/log.pub
```

On an address other machines can reach, the server refuses to start without
`--token-file` unless you pass `--open-append`. Each client address is limited to
`--rate` appends and `--read-rate` reads per second. The server speaks plain
HTTP, so across a network put a TLS reverse proxy in front of it, or the token
travels in the clear. **Behind a proxy, still use `--token-file`:** the server
then listens on a local address, so it starts without one and anyone who reaches
the proxy could append. All clients also share the proxy's address there, so rate
limit at the proxy and set `--rate 0 --read-rate 0`. The GitHub Action takes the
token as its `token` input.

A log folder has one writer at a time: while a server
has it, `forelock anchor --dir` on the same folder is refused, so use
`--server`. The HTTP API is specified in
[docs/proof-format.md](docs/proof-format.md). A start-to-finish walkthrough with
tokens and a witness is in [docs/self-host.md](docs/self-host.md).

## The canary

A signed public status feed about whether RSA and elliptic-curve cryptography are
still considered safe: `GREEN`, `WATCH` or `ALERT` (or `UNREVIEWED` while the signals are drafts). It only aggregates
**public facts that the maintainers curate**, with links to the sources, and the
curation is partly AI-assisted (see the review note below); it never tests,
attacks or factors anything, and it is informational, not a guarantee.

```sh
./forelock canary status                       # level and signals from signals/signals.json
./forelock canary keygen --out-dir canary-key  # a feed signing key (ML-DSA-65)
./forelock canary sign --key canary-key/canary.key --out feed.json
./forelock canary verify feed.json --pubkey canary-key/canary.pub

# the offline dashboard in web/canary/ (plain HTML, CSS and JS, no external requests)
cp feed.json canary-key/canary.pub web/canary/
python3 -m http.server -d web/canary 8000     # open http://127.0.0.1:8000
```

The level is a documented pure function of the signal statuses (any alert gives
ALERT; two or more watch give WATCH; any unreviewed signal gives UNREVIEWED; otherwise GREEN). **Seven of the eight shipped
signals were checked against their sources with AI assistance on 2026-12-03 and
still need a maintainer's spot-check; the NSA CNSA 2.0 signal is unreviewed**. See
[docs/canary.md](docs/canary.md) for the schema, the signed format, publishing
to GitHub Pages and the (research-only) tripwire idea.

### Canary signing key

The published canary feed is signed with an ML-DSA-65 key whose fingerprint
(SHA-256 of the public key) is:

```
8221bfc11359b10ae730839c55195b74ef2666e958e8b65256eaef4a3bdce8b7
```

The same fingerprint is shown at the bottom of the
[dashboard](https://ghost1412.github.io/forelock/). To check a feed yourself,
download `feed.json` and `canary.pub` from the dashboard's site, confirm that
`canary.pub` has the fingerprint above, and run `canary verify`:

```sh
# the fingerprint is the SHA-256 of the key bytes (the base64 body of the PEM file)
grep -v -- '-----' canary.pub | base64 -d | sha256sum

forelock canary verify feed.json --pubkey canary.pub
```

(On Windows run the first command in Git Bash or WSL.)

Only trust a feed that verifies under a key whose fingerprint you obtained from
this repository and not from the same page that serves the feed.

## GitHub Action

`action.yml` is a composite action, "Forelock Anchor": it builds (or downloads and
checksum-verifies) `forelock`, anchors every matched file or git commit, runs
`forelock verify` on each proof pinned to your log key (and witness quorum), fails
the step on any problem, and uploads the `.qproof` files as a workflow artifact.

```yaml
- uses: ghost1412/forelock@d64ee7000e6d3b664b672487438d48465445cb34  # v0.1.0-rc.2; pin a full commit SHA, there is no moving tag
  with:
    paths: dist/**
    server: https://log.example.org
    pubkey: ${{ vars.FORELOCK_LOG_PUBKEY }}      # path or inline PEM
    # witness-keys: ${{ vars.FORELOCK_WITNESS_KEYS }}
    # quorum: 2
```

Inputs: `paths`, `git-range`, `server` (or `log-dir`), `pubkey`, `witness-keys`,
`quorum`, `upload-proofs`, `artifact-name`, `version`. Examples:
[anchor a release](examples/workflows/anchor-release.yml) and
[anchor signed commits](examples/workflows/anchor-commits.yml). The action's logic
is `action/anchor.sh`, which runs outside GitHub too.
`.github/workflows/release.yml` builds binaries for linux, darwin and windows
(amd64, arm64) on a `v*` tag.

## Checkpoint feed

```sh
./forelock feed append --server http://127.0.0.1:8080 --pubkey forelock-log/log.pub
./forelock feed verify checkpoints-feed/*.jsonl --pubkey forelock-log/log.pub
```

appends the log's latest signed checkpoint (and cosignatures) to a git-tracked file
that a workflow can commit, so the operator cannot later show a different tree for
the same size. See [docs/external-anchoring.md](docs/external-anchoring.md).

## OpenTimestamps: a time bound that does not rely on the log operator

A single operator's clock is the weak point of any log. `forelock ots` stamps the
SHA-256 of each checkpoint in the Bitcoin chain through
[OpenTimestamps](https://opentimestamps.org/) calendar servers, so a verifier can get
a **checkpoint existed no later than this Bitcoin block** bound that needs neither
the operator nor the witnesses. OpenTimestamps and its calendars are third-party
services; Bitcoin is never trusted implicitly: you confirm a block with a header from
your own node, or opt in to a block explorer, which adds trust in that service.

```sh
./forelock ots stamp --calendar CALENDAR_URL             # latest checkpoint of ./forelock-log -> ots-anchors/<digest>.ots (pending)
./forelock ots upgrade ots-anchors --calendar CALENDAR_URL   # hours later: replace pending attestations with Bitcoin ones
./forelock ots verify ots-anchors/<digest>.ots --checkpoint contract.txt.qproof --pubkey forelock-log/log.pub
# ... "not independently checked against Bitcoin": no time claimed yet
./forelock verify contract.txt contract.txt.qproof --pubkey forelock-log/log.pub \
    --ots ots-anchors/<digest>.ots --block-header-file block.hdr
# ... "checkpoint existed no later than <block time>" only if the header matches
```

Without `--calendar`, `stamp` uses the public aggregators of the OpenTimestamps
reference client. **Those were not reachable from the environment this was built in,
so the commands above have only been run against a fake local calendar**:
`examples/demo-ots.sh` does exactly that, with an invented "block", and is not
evidence of anything. Details, the trust model, what an attestation does and does not
prove, and the quantum caveat (Bitcoin's own signatures are ECDSA; the timestamp
rests on its proof-of-work hash chain) are in
[docs/external-anchoring.md](docs/external-anchoring.md).

## Documentation

* [docs/proof-format.md](docs/proof-format.md): exact byte formats (entries,
  checkpoints, cosignatures, `.qproof` versions 1, 2 and 3, dual signatures, log
  directory, HTTP APIs, checkpoint feed) and the verification algorithm.
* [docs/threat-model.md](docs/threat-model.md): what a proof does and does not
  establish, who you have to trust, and what witnesses fix and do not.
* [docs/witnesses.md](docs/witnesses.md): the witness protocol, trust model and how
  to run a witness.
* [docs/canary.md](docs/canary.md): signals, aggregation rules, the signed feed and
  the dashboard.
* [docs/external-anchoring.md](docs/external-anchoring.md): the `Anchorer`
  interface, the git checkpoint feed and OpenTimestamps (`forelock ots`).
* [docs/launch-checklist.md](docs/launch-checklist.md): a draft checklist for a
  public launch (nothing is posted anywhere).

## Library

The core is a Go library: `pkg/hashing`, `pkg/merkle` (RFC 6962 tree, inclusion
and consistency proofs), `pkg/pqsig` (ML-DSA-65 and SLH-DSA-SHAKE-128s), `pkg/log`, `pkg/proof`,
`pkg/anchor` (including the `Anchorer` interface, the git feed and the OpenTimestamps anchorer),
`pkg/ots` (the `.ots` format and calendar protocol), `pkg/witness` and `pkg/canary`. The module path is `github.com/ghost1412/forelock`.

## Roadmap

See [ROADMAP.md](ROADMAP.md) for all phases and where help is welcome.

Forelock is four modules on one shared core.

| Module | Problem | Status |
|---|---|---|
| `anchor` (Proof-of-Past) | Old signatures become forgeable | Phase 1 done; witnesses added in Phase 2 |
| `canary` | Nobody knows when RSA falls | Phase 2: signed feed, aggregation rules and static dashboard built; seed signals need maintainer review |
| `claim` | Keys stop proving ownership | planned: pre-commit to a post-quantum key today, reclaim identity later |
| `breaker` | Migration is too slow | planned: switch services to pre-staged post-quantum keys when the canary fires |

Phase 2 status, piece by piece:

- [x] Witnesses: `pkg/witness`, `forelock witness`, `log serve --witness`, proof
  format version 2, `verify --witness-key/--quorum`, `anchor --wait-witnesses`
  (tested, including a log with three witnesses and a split-view attempt)
- [x] External anchoring: an `Anchorer` interface and a git-tracked checkpoint feed
  (`forelock feed`), plus an OpenTimestamps anchorer (`forelock ots`, tested against
  a fake calendar in tests; `ots stamp` was also accepted by the four public
  calendars on 2026-12-04; `ots upgrade` and verification against a Bitcoin
  merkle root from a public explorer worked on 2026-12-05)
- [x] Canary: signals schema, aggregate level, signed feed, `forelock canary`,
  static dashboard in `web/canary/`
- [x] The composite action (self-test workflow), `release.yml` and
  `canary-pages.yml`, each run on GitHub
- [x] Dual signing: optional SLH-DSA-SHAKE-128s second signature on log checkpoints
  (`log init --dual`, `log upgrade --dual`, proof version 3, `verify --pubkey-slh
  --require-both`), tested with NIST ACVP vectors, tamper and downgrade tests and a
  fuzz run. Not done: dual signing of witness cosignatures and the canary feed
- [x] Launch material: a draft checklist, Show HN title and blog outline. Nothing is
  posted
- [ ] Not done: maintainer review of the canary seed signals; a public reference log
  and independent witness operators; an independent security audit; the tripwire
  key (research only, never implemented)

There is no attacking or key-breaking code in this project, and there will not
be: the canary only observes.

## Development

```sh
gofmt -l .        # must print nothing
go vet ./...
go test ./...         # includes the slow dual-signing tests
go test -race ./...   # skips those; run both
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for where help is most useful and the ground
rules (no home-made cryptography, strict parsers, honest docs).

## License

Apache License 2.0, see [LICENSE](LICENSE).
