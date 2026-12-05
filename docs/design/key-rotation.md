# Key rotation and revocation (DRAFT)

**Design only. Nothing here is implemented, and nothing is decided.**

## Today

A log has one ML-DSA-65 key, plus one SLH-DSA key in dual mode. The default
origin is derived from the first key's fingerprint. A proof names the signing
key's fingerprint, verifiers pin keys out of band, a witness follows one log
key, and the canary feed has its own key. Retiring a key means publishing a new
one by hand.

## Goals

1. Old `.qproof` files stay verifiable.
2. A verifier who trusts the old key can learn the new one without trusting
   whoever delivers the news.
3. A stolen key can be marked as untrustworthy from a stated point on.

Not a goal: recovering from a theft that nobody noticed or dated.

## Proposal

**Planned rotation.** The log appends a *key transition record* naming the old
and new fingerprints and the tree size at which the new key takes over. The
record is signed by the old and the new key (both signature schemes in dual
mode). The tree and origin continue, so consistency proofs still span the
change. A verifier follows the chain of records from the key it pinned.

**Compromise.** A transition signed by a stolen key proves nothing, because the
thief can make one too. So revocation cannot rest on the stolen key:

* The revocation states the last tree size and root the operator vouches for.
* That point needs evidence independent of the key: witness cosignatures, or a
  confirmed OpenTimestamps stamp, from before the compromise.
* Verifiers accept old-key proofs only up to that point, and obtain the new key
  out of band, as they did the first one.

Proofs with no independent time evidence cannot be saved after a theft. The
documentation must say so.

## Effect on the other parts

* **Old proofs:** unchanged bytes. After a planned rotation they verify under
  the old key as before.
* **Witnesses:** must check a transition record before cosigning under a new
  key, and keep the record in their state.
* **Canary:** a separate key and feed. The same dual-signed transition idea
  applies; today the fix is to publish a new fingerprint.

## Changes this would need (each needs owner decision)

1. A new signed byte format for transition records: **needs owner decision**.
2. A new proof version, or a side file, to carry the chain (the parser rejects
   unknown fields): **needs owner decision**.
3. New verifier options and results, including a revocation list the verifier
   supplies: **needs owner decision**.
4. A witness protocol and state change: **needs owner decision**.
5. A canary feed format change: **needs owner decision**.
6. Whether to do this at all before an external review: **needs owner decision**.

## Open questions

* Should the operator pre-commit to the next key at log creation, so a thief
  cannot choose the successor?
* Where do verifiers get revocations, and what if they cannot?
* How many witnesses are enough to date a compromise point?
