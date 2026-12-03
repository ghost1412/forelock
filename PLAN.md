# Forelock — Project Plan

> Working name. "Q-Day" = the day RSA/ECC signatures become forgeable (by quantum computers or any other breakthrough).

## 1. Thesis

Everyone is building *new* post-quantum crypto. Almost nobody protects what RSA/ECC **already** secured.
On Q-Day:

1. Every old RSA/ECC signature becomes deniable (contracts, releases, commits, certificates).
2. Holding a private key no longer proves ownership.
3. Nobody gets a public warning that it happened.
4. Organisations can't switch fast enough.

Forelock is a **post-Q-Day trust layer**: one open-source toolkit with four modules on a shared core.

| Module | Problem | One-liner |
|---|---|---|
| `anchor` (Proof-of-Past) | Old signatures become forgeable | Prove a signature/document existed *before* Q-Day |
| `canary` | Nobody knows when RSA falls | Public early-warning signal |
| `claim` (Ownership Insurance) | Keys stop proving ownership | Pre-commit to a PQ key today, reclaim identity later |
| `breaker` (Circuit Breaker) | Migration is too slow | Auto-switch services to pre-staged PQ keys when the canary fires |

**Non-goal:** no attacking, cracking, or key-breaking code anywhere in this project. The canary only *observes*.

## 2. Core security principle

**All evidence must survive Q-Day itself.** Therefore:

- Evidence relies on **hash functions** (SHA-256 / SHA3-256), which remain secure against quantum attacks at these sizes.
- Anything signed by the log is signed with **post-quantum signatures** (ML-DSA-65, FIPS 204). Never RSA/ECDSA for evidence.
- RFC 3161 timestamp authorities sign with RSA/ECDSA, so they are **not** relied on as primary evidence (optional extra only).
- Evidence must be **renewable** (re-anchor under new hash algorithms if one weakens — RFC 4998 concept).
- Evidence must be **independently verifiable offline**, without trusting our server.
- Never invent cryptography. Only compose standard primitives.

## 3. Shared core architecture

```
                ┌──────────────────── CORE (Go library) ────────────────────┐
                │ hashing      : SHA-256 + SHA3-256 dual digests             │
                │ merkle       : RFC 6962-style append-only Merkle tree      │
                │ log          : append-only transparency log + checkpoints  │
                │ pqsig        : ML-DSA-65 signing / verifying (CIRCL)       │
                │ proof        : self-contained proof bundles (JSON)         │
                │ witness      : external anchors for checkpoints (pluggable)│
                └────────────────────────────────────────────────────────────┘
                      │             │              │              │
                   anchor        canary          claim         breaker
```

### Key concepts
- **Entry**: dual digest (SHA-256 + SHA3-256) of an artifact + metadata (type, optional label). Raw content never leaves the user's machine.
- **Log**: append-only Merkle tree of entries (RFC 6962 hashing: leaf = H(0x00 ‖ data), node = H(0x01 ‖ l ‖ r)).
- **Checkpoint**: `{origin, tree_size, root_hash, timestamp}` signed with the log's ML-DSA-65 key.
- **Proof bundle** (`.qproof` JSON): entry + inclusion proof + signed checkpoint + log public key fingerprint + (later) witness/external anchors. Verifiable fully offline.
- **Witness** (Phase 2+): checkpoint roots co-signed by independent witnesses and/or anchored to public hash-chains (e.g., OpenTimestamps / Bitcoin block headers, which stay hash-linked even if ECDSA breaks).

## 4. Language & stack

- **Go 1.24+** for core, CLI, and log server (single static binary, strong security-tool ecosystem).
- **github.com/cloudflare/circl** for ML-DSA-65; Go stdlib `crypto/mlkem` for ML-KEM when needed (claim/breaker).
- Storage: embedded file/BoltDB-style store for MVP; PostgreSQL for hosted version later.
- **TypeScript** web dashboard for the canary (Phase 2).
- **Python / JS SDKs** wrapping the HTTP API (Phase 3).

## 5. Repository layout

```
forelock/
  cmd/forelock/            # single CLI binary: forelock anchor | verify | log | (canary | claim | breaker later)
  pkg/hashing/
  pkg/merkle/
  pkg/pqsig/
  pkg/log/             # log store, append, checkpoints
  pkg/proof/           # bundle format, build + verify
  pkg/anchor/          # anchoring logic for files, signatures, git commits
  internal/server/     # HTTP log server
  docs/                # threat model, proof format spec, design notes
  examples/
  .github/workflows/   # CI
```

## 6. Roadmap

| Phase | Ships | Goal |
|---|---|---|
| **1** (~6 wks) | Core + `anchor` CLI + self-hostable log server + offline `verify` | Works end to end on files, detached signatures, git commits |
| **2** (~4 wks) | `canary` (observer + public dashboard), witnesses/external anchoring, GitHub Action, public launch | Stars |
| **3** (~6 wks) | Hosted API, accounts, API keys, usage tiers, Python/JS SDKs | First revenue |
| **4** (~6 wks) | `claim`: PQ key commitments for any identity (SSH, GPG, code signing, wallets, domains) + reveal/verify protocol | Identity market |
| **5** (later) | `breaker`: agent that listens for canary and switches services to pre-staged PQ keys | Enterprise upsell |

**Rule: don't start a phase until the previous one works for real users.**

### Phase 1 — detailed MVP scope
CLI commands:
- `forelock log init` — create a local log (generates ML-DSA-65 log key).
- `forelock log serve --addr :8080` — HTTP server: `POST /v1/entries`, `GET /v1/checkpoint`, `GET /v1/proof/{index}`, `GET /v1/consistency?old=&new=`.
- `forelock anchor <file>` — hash locally, submit (to local log or `--server`), write `<file>.qproof`.
- `forelock anchor --sig <file.sig> --data <file>` — anchor a detached signature (RSA/ECDSA/PGP) together with what it signs.
- `forelock anchor --git <rev-range>` — anchor commit hashes and their signatures.
- `forelock verify <file> <file.qproof> [--pubkey log.pub]` — fully offline verification.
- `forelock log verify` — check log integrity and checkpoint consistency.

Quality bar:
- Unit tests for every package; RFC 6962 test vectors for Merkle proofs.
- Tamper tests: modified file, modified proof, wrong key, forged checkpoint all fail.
- `go vet`, `gofmt`, CI workflow.
- Docs: README with 30-second demo, `docs/proof-format.md`, `docs/threat-model.md`.

## 7. Business model (open core)

| Free / open source | Paid |
|---|---|
| CLI, library, self-hosted log, offline verifier | Hosted anchoring API (tiered: $49–499/mo) |
| GitHub Action | Legal-grade evidence reports |
| Public canary dashboard | Bulk archive anchoring for institutions ($20k–200k+/yr) |
| `claim` protocol | Managed recovery service, `breaker` enterprise agent, on-prem + compliance |

First buyers: e-signature companies, law firms/notaries, universities (degree records), then banks/government.

## 8. Growth (stars) plan

1. README hook: *"Every RSA signature ever made will become forgeable. Prove yours are real — before Q-Day."* + GIF + one-line install.
2. Launch canary dashboard + Show HN + r/crypto + r/netsec + Product Hunt in one week.
3. GitHub Action for anchoring releases/signed commits (organic spread).
4. Write-up: "What happens to old signatures after Q-Day".
5. Good-first-issues: new artifact adapters (PDF signatures, DocuSign exports, container images).

## 9. Risks

- **Trust is the product** → standard primitives only, published spec, external audit before paid launch.
- **Legal acceptance is slow** → developers first, institutions later.
- **Messaging** → urgency without fear-mongering; Q-Day timing is uncertain.
- **Scope creep** → strict phase gates.
