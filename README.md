# Forelock

**Every RSA signature ever made will become forgeable. Prove yours are real, before Q-Day.**

Forelock is an open-source toolkit for the day RSA and elliptic-curve
signatures stop meaning anything. Its first module, **`anchor`**, produces
evidence that a file, a detached signature or a git commit **already existed
before Q-Day**, evidence that does not depend on RSA or ECC and that anyone can
check offline.

> Status: Phase 1 MVP, unaudited. Do not use it as your only evidence in a
> legal setting. Read the [threat model](docs/threat-model.md) first.

## What it is

* `forelock anchor` hashes an artifact **locally** (SHA-256 and SHA3-256) and
  submits only the digests to an append-only Merkle transparency log.
* The log signs checkpoints (tree size, root hash, timestamp) with **ML-DSA-65**
  (FIPS 204), a post-quantum signature scheme.
* You get a self-contained `.qproof` file: the entry, a Merkle inclusion proof
  and the signed checkpoint.
* `forelock verify` checks it **fully offline**: recompute the digests from your
  file, recompute the leaf, check the inclusion proof and the post-quantum
  signature, and compare the signer against a log key you trust.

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

## 30-second quickstart

You need Go 1.24 or later.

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

`examples/demo.sh` runs this sequence in a temporary directory.

Always pass `--pubkey`. Without it `forelock verify` can only use the public key
embedded in the proof file, which an attacker can forge along with everything
else, and it says so loudly. Publish your `log.pub` (or at least its
fingerprint) where verifiers can find it independently of the proofs.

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

The server has no authentication in this phase; keep it on a trusted network or
behind a reverse proxy. The HTTP API is specified in
[docs/proof-format.md](docs/proof-format.md).

## Documentation

* [docs/proof-format.md](docs/proof-format.md): exact byte formats (entries,
  checkpoints, `.qproof`, log directory, HTTP API) and the verification algorithm.
* [docs/threat-model.md](docs/threat-model.md): what a proof does and does not
  establish, and who you have to trust.

## Library

The core is a Go library: `pkg/hashing`, `pkg/merkle` (RFC 6962 tree, inclusion
and consistency proofs), `pkg/pqsig` (ML-DSA-65), `pkg/log`, `pkg/proof` and
`pkg/anchor`. The module path is a placeholder: `github.com/ghost1412/forelock`.

## Roadmap

Forelock is four modules on one shared core.

| Module | Problem | Status |
|---|---|---|
| `anchor` (Proof-of-Past) | Old signatures become forgeable | **Phase 1, this release** |
| `canary` | Nobody knows when RSA falls | planned: observer and public dashboard, plus witnesses and external anchoring for checkpoints |
| `claim` | Keys stop proving ownership | planned: pre-commit to a post-quantum key today, reclaim identity later |
| `breaker` | Migration is too slow | planned: switch services to pre-staged post-quantum keys when the canary fires |

There is no attacking or key-breaking code in this project, and there will not
be: the canary only observes.

## Development

```sh
gofmt -l .        # must print nothing
go vet ./...
go test -race ./...
```

## License

Apache License 2.0, see [LICENSE](LICENSE).
