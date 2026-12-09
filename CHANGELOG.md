# Changelog

Forelock is an unaudited pre-release. Read
[docs/production-readiness.md](docs/production-readiness.md) before relying on it.
No file or proof format changed in any release so far: a proof made by
v0.1.0-rc.1 verifies with later versions and the other way round.

## Unreleased (planned as v0.1.0-rc.3; not tagged yet)

Fixes from an internal, AI-assisted adversarial review (not an independent audit).
No format changed.

* `forelock verify` with a witness quorum now labels the checkpoint time as the
  log operator's own claim and points to the witnessed time. Cosignatures do not
  cover the checkpoint timestamp, so an operator can re-sign a witnessed tree head
  with an earlier date; a fix needs a new format ([draft](docs/design/cosignature-v2.md)).
* `verify` warns when a listed witness key is the log's own key.
* Text from proofs, feeds and signals is escaped before it is printed (control
  characters, bidirectional overrides).
* `.ots` files: a limit on operations per node, on attestations and on evaluation
  work, and a size cap when read. A hostile file could take seconds and hundreds of
  MB.
* `forelock canary verify` shows the feed's age and takes `--max-age`.
* Docs: the backdating limit, parser quirks (case-insensitive keys, last duplicate
  wins), and that `verify` exits 0 without `--pubkey`.
* Dependabot configuration for weekly Go module and Actions update PRs.

## v0.1.0-rc.2

### Behaviour that may affect existing setups

* `forelock log serve` and `forelock witness serve` refuse to listen on an
  address other machines can reach (anything but `127.0.0.1`, `::1`, `localhost`)
  unless you give `--token-file`, or `--open-append` / `--open-cosign` to allow
  everyone. Listening on a local address works as before.
* A log folder and a witness folder now have one writer: opening one that another
  Forelock process has open fails at once. Anchor into a running log with
  `--server`, not `--dir`. Folders get a small empty file named `lock`.
* Each client address of a served log or witness is limited to 5 writes and 50
  reads per second by default (`--rate`, `--read-rate`; 0 turns a limit off). The
  client waits out a short `Retry-After`.
* On Windows, `log init` and `log upgrade` restrict the log folder to the
  current user. `log serve` and `anchor --dir` warn when a folder lets other
  accounts in.
* `.qproof`, canary feed and signals files larger than 16 MiB are refused.

### Added

* Bearer tokens for appending to a log (`log serve --token-file`; clients send
  `FORELOCK_TOKEN`, the GitHub Action takes a `token` input) and for cosigning at
  a witness (`witness serve --token-file`; the log sends tokens from
  `--witness-token-file`). Tokens decide who may ask; they are not part of any
  proof and do not change what is signed.
* Per-client rate limits (see above).
* `examples/demo.ps1`, a Windows demo of a log and a witness with tokens, run in CI.
* `docs/self-host.md`: a walkthrough that was run end to end. Its Caddy and
  nginx examples are untested and say so.
* A convention for publishing a list of witnesses (`docs/witnesses.md`).
* Fuzz tests for Merkle proofs and for the log and witness request bodies.
* CI builds, tests and runs the binary on macOS (Apple Silicon and Intel) and
  Linux ARM.

### Fixed

* A test that tampered with the wrong bytes now and then.

### Not done yet

Independent audit, independent witnesses and a public log, key rotation and
revocation, separate custody of the two log keys, TLS in the servers, locked-down
witness and canary key folders. See the readiness page.

## v0.1.0-rc.1

First pre-release: anchoring files, signatures and git commits in a Merkle log
with ML-DSA-65 (and optional SLH-DSA) signed checkpoints, offline verification,
witnesses, OpenTimestamps anchoring, the signed canary feed and the GitHub Action.
