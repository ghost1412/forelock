# Threat model

Forelock produces **evidence that a specific sequence of bytes existed, and
was recorded by a particular log, no later than a particular time**. This page
states precisely what that evidence does and does not establish, who you have to
trust, and what the next phase adds.

## The problem

RSA and elliptic-curve signatures will become forgeable once a sufficiently
large quantum computer (or any other breakthrough) exists: "Q-Day". After that,
a bare signature on a contract, release or commit is no longer evidence that
the key holder signed it, because anyone could have made it. What still
carries weight is proof that the signature **already existed before** Q-Day.

## What a valid proof establishes

Verification succeeds only if all of these hold:

1. **The artifact is the one that was logged.** Its SHA-256 *and* SHA3-256
   digests and size equal those in the log entry. Modifying a single bit of the
   file, signature or commit makes verification fail. For a detached signature,
   both the signature and the data it signs are bound together in one entry.
2. **The entry is in the log's Merkle tree** at the stated position, under the
   root hash in the checkpoint (RFC 6962 inclusion proof).
3. **The log's key signed that checkpoint**, using ML-DSA-65, a post-quantum
   signature scheme. The checkpoint states the tree size, root and a timestamp.
4. **The key is the one you trust**, if (and only if) you supplied it with
   `--pubkey`.

Taken together: *"the holder of this log key attested, at the checkpoint time,
to a tree containing a record of this artifact"*. Because only hashes and a
post-quantum signature are involved, none of this evidence weakens on Q-Day.

## What a valid proof does NOT establish

* **Who signed or authored the artifact.** The proof shows existence at a time,
  not authorship. It says nothing about which key made an anchored signature.
* **That an anchored signature was valid.** `forelock anchor --sig` hashes the
  signature as opaque bytes; it does not check it. If you want evidence that a
  signature was genuine, verify it with the original tooling **before**
  anchoring, and keep that verification output.
* **That the contents are true, lawful or what they claim to be.** Only that
  these bytes were recorded.
* **Anything before the log was started or before the artifact was submitted.**
  The earliest time the proof supports is the checkpoint time, not the
  creation time of the artifact.
* **An absolute time from an independent source.** The checkpoint timestamp is
  the log operator's clock (see below).
* **Legal admissibility.** The project is unaudited MVP software. Do not rely
  on it as sole evidence in a legal setting.
* **Confidentiality of low-entropy content.** Only digests leave your machine,
  but if a file is guessable (a short password, a small set of possible
  documents), a digest lets someone confirm a guess. Labels and metadata are
  public.

## Whom you must trust

### The log operator (clock and honesty)

A single operator runs the log and its key. In Phase 1 that is the whole
trust root, and it has real consequences:

* **Backdating.** The operator controls the clock and the file. An operator, or
  anyone who obtains the log key, can create a log (or add entries) and sign
  checkpoints with *any* timestamp, including one before Q-Day. Nothing in a
  single-operator log can prevent this. This is the central reason the
  evidence is only as strong as your trust in the operator.
* **Key compromise.** Whoever holds the private key can sign checkpoints for
  trees of their choosing. Protect `log.key`, and pin the public key, not just
  the proof.
* **Split view / equivocation.** An operator can show different trees to
  different people. A single proof cannot reveal this; only comparing
  checkpoints across independent observers (consistency proofs between
  checkpoints that several parties hold) can.
* **Deletion or loss.** The operator can delete the log. Proof bundles are
  self-contained, so a holder of a `.qproof` and the log public key loses
  nothing. But if you have not kept the `.qproof`, a vanished log cannot
  regenerate it.
* **Spam and abuse.** The MVP server has no authentication or rate limiting:
  anybody who can reach it can append (within size limits). Run it on a
  trusted network or behind a reverse proxy.

This is why **witnesses come in Phase 2**: independent parties that
co-sign, or external hash-chains that anchor, checkpoint roots. A witnessed
checkpoint can no longer be backdated or forked by the operator alone,
because a third party's attestation, made at the real time, commits to the
root. Until then, treat a Phase 1 proof as "this log operator says so".

### The verifying key

The embedded public key in a `.qproof` is not evidence of anything: an attacker
can run their own log, anchor a fabricated document, and ship a perfectly
self-consistent bundle with their own key embedded. `forelock verify` therefore
treats the embedded key as **untrusted** and prints a prominent warning when it
is the only key available. Get the log's public key (or its fingerprint) from
the operator through a channel you trust (a signed release, a website you
control, a printed fingerprint in a contract) and pass it with `--pubkey`.
Verification then fails for a bundle made under any other key.

### Transport

When anchoring to a remote server over HTTPS, TLS (which today uses RSA or
ECDSA) protects only privacy and availability of the request. The integrity of
the result does not depend on it: the client verifies the returned inclusion
proof and ML-DSA signature before writing a proof, and pins the key with
`--pubkey`.

## Cryptographic assumptions

* **SHA-256 and SHA3-256 collision and preimage resistance.** Known quantum
  attacks (Grover, BHT) reduce but do not break these at 256-bit output.
  Entries record both, so evidence survives the failure of one. If a hash
  family weakens in the future, evidence can be *renewed* by re-anchoring the
  artifact (or an earlier proof) under a stronger algorithm while the old
  proof is still credible (the idea behind RFC 4998).
* **ML-DSA-65 (FIPS 204)** unforgeability, via the CIRCL implementation. It
  is a standardized lattice scheme, but young; the log key should be rotated
  and witnessed rather than trusted indefinitely.
* **RFC 6962 Merkle tree** second-preimage resistance, provided by the 0x00 /
  0x01 domain-separation prefixes.
* **Canonical serialization.** Entries and checkpoints are hashed or signed as
  exact byte strings (see [proof-format.md](proof-format.md)); there is no JSON
  canonicalization ambiguity.

Forelock contains no code that attacks or breaks any cryptographic scheme.

## Out of scope for Phase 1

External anchoring (OpenTimestamps, Bitcoin headers, witness cosignatures),
authentication and rate limiting on the server, multi-process locking of a log
directory, key rotation, and independent security audit.
