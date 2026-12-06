# Design draft: cosignature v2 (nothing built)

Status: DRAFT for the owner. It changes a signed format, so it is not started.

## The gap

A witness cosignature signs: the witness's own time, and the checkpoint's origin,
tree size and root hash (`pkg/witness/cosignature.go`). It does not sign the log's
checkpoint timestamp, or the log's key.

An internal review (2026-12-07, an AI-assisted pass, not an audit) showed what
follows. A log operator can take a tree head that witnesses really cosigned and
sign it again with an earlier checkpoint timestamp, with its own key, or with a
different log key under a copied origin string. The real cosignatures still match
(same origin, size and root), so `verify --quorum` passes. The proof's
"recorded no later than" line is then false; its "witnessed no later than" line is
still true. Nothing a verifier is told about the *witnessed* time is wrong, which is
why the CLI now labels the checkpoint time as the operator's claim.

## Proposal

* A new signature context, `forelock-cosignature-v2`, whose signed bytes also
  contain the log key fingerprint and the checkpoint timestamp.
* Witnesses refuse a checkpoint whose timestamp is far before the witness's own
  clock (today they only refuse one older than the previous checkpoint).
* The proof carries the version, and a verifier counts only cosignatures whose
  version it accepts. Old proofs keep verifying under v1 and are shown as
  "checkpoint time not covered".

## Costs and risks

* A format change: proof format, witness protocol, `docs/proof-format.md`,
  `docs/witnesses.md`, golden files. It needs an audit-grade review, not a quick
  patch.
* Witnesses already running must be upgraded; mixed v1/v2 quorums need a rule.
* It does not remove the need for independent witnesses: it only makes the time
  they attest bind to the checkpoint they saw.

## Not decided

Whether to do this before or after an external review of the formats, and whether
to bump the proof version or add a field.
