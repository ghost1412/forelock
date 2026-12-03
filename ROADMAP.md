# Roadmap

Forelock is a post-Q-Day trust layer: tools that keep digital trust intact if RSA and elliptic-curve cryptography stop being safe, whether from quantum computers or any other breakthrough. It is built as four modules on one shared core (hashing, a Merkle transparency log, post-quantum signatures, proof bundles).

The phases below are built in order. A phase starts only after the previous one works for real users.

## Modules

| Module | Problem it addresses | Status |
|---|---|---|
| **anchor** | Old RSA/ECC signatures become forgeable. Prove a file, signature or git commit existed *before* that day. | Phase 1 done |
| **canary** | Nobody gets a public warning when RSA is considered broken. A signed, public status signal. | Phase 2 built; seed signals need maintainer review |
| **claim** | A private key stops proving ownership. Commit to a post-quantum key today, reclaim identity later. | Planned |
| **breaker** | Migration takes too long. Switch services to pre-staged post-quantum keys when the canary fires. | Planned |

## Phases

### Phase 1: anchor (done)
- `forelock anchor` for files, detached signatures and git commits
- Append-only Merkle log with ML-DSA-65 signed checkpoints
- Offline verification with SHA-256 and SHA3-256 digests
- Self-hostable log server

### Phase 2: trust and visibility (built, awaiting real-world testing)
- Witnesses that co-sign log checkpoints, so one operator cannot backdate or show different histories
- Canary: a signed status feed and a public dashboard
- GitHub Action for anchoring releases and commits
- Pre-built release binaries
- Dual signing of log checkpoints with ML-DSA-65 and SLH-DSA-SHAKE-128s (optional, built and tested; proof format version 3). Future work: dual-signed witness cosignatures and canary feed, key rotation

The GitHub Action and the release and Pages workflows have not yet run on GitHub, and the canary's signals still need a maintainer's spot-check (one is unreviewed).

### Phase 3: hosted service and SDKs
- Hosted anchoring API with accounts and API keys
- Python and JavaScript libraries
- Batch anchoring for large archives

### Phase 4: claim
- Post-quantum key commitments for identities such as SSH, GPG, code-signing and wallet keys
- Reveal and verify protocol

### Phase 5: breaker
- An agent that reacts to the canary and switches services to pre-staged post-quantum keys

## Where help is welcome
- Adapters for more artifact types (PDF signatures, container images, package registries)
- Independent witness operators
- Review of the proof format and threat model
- Reproducible-build and packaging work
- Documentation and translations

Look for issues labeled `good first issue`.

## Non-goals
Forelock contains no code that attacks, factors or breaks any cryptographic scheme. It is unaudited research software; do not rely on it as your only evidence in a legal setting.
