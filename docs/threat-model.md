# Threat model

Forelock produces **evidence that a specific sequence of bytes existed, and
was recorded by a particular log, no later than a particular time**. This page
states precisely what that evidence does and does not establish, who you have to
trust, and what witnesses (Phase 2) add and do not add.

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
   If the log signs in dual mode and you verify with `--require-both`, a second,
   hash-based signature (SLH-DSA) by a second pinned key must verify as well.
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

A single operator runs the log and its key. Without witnesses that is the whole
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
* **Spam and abuse.** Without `--token-file`, anybody who can reach the server
  can append (within size limits and the rate limit). See "Access to the log
  server" below.

Witnesses (Phase 2) address backdating, split views and rewriting of history,
as described in the next section. A proof with no witness quorum is still only
"this log operator says so".

## What witnesses fix, and what remains

A **witness** ([witnesses.md](witnesses.md)) is an independent party with its own
ML-DSA-65 key that cosigns a checkpoint only if it provably extends the last
checkpoint it cosigned. A verifier that requires a quorum of K trusted witnesses
(`forelock verify --witness-key ... --quorum K`) gets these properties.

**Fixed (given that fewer than K of your trusted witnesses collude with the log):**

* *Backdating.* To make a checkpoint look older than it is, the operator would need
  K witnesses to attest to a time of their own that is earlier than the real one.
  The proof reports "witnessed no later than" the K-th earliest witness
  timestamp, taken from the witnesses' clocks, not the operator's. A witness also
  refuses a checkpoint dated before the one it stored, or dated more than 10
  minutes ahead of its own clock.

  **A limit you must know about:** a cosignature signs the witness's own time and
  the checkpoint's origin, size and root. It does not sign the log's checkpoint
  timestamp or the log's key. An operator can therefore re-sign a witnessed tree
  head with an earlier checkpoint timestamp, and the real cosignatures still count
  toward the quorum. The "recorded no later than" line is then the operator's false
  claim, while "witnessed no later than" stays true. `forelock verify` now labels
  the first as the operator's claim when a quorum is used. Rely on the witnessed
  time. A fix needs a new cosignature format: see
  [design/cosignature-v2.md](design/cosignature-v2.md) (draft, nothing built).
* *Split view.* A witness never cosigns two different trees of the same size or two
  histories that diverge. Two verifiers who trust the same witnesses cannot be
  shown contradicting trees that both carry a quorum.
* *Rewriting history after the fact.* A witness holds the old root and refuses any
  later checkpoint that does not extend it, so deleting or altering an entry that
  was already covered by a cosigned checkpoint is detectable (the log can no
  longer produce a consistency proof, and an honest witness refuses it).

**Not fixed, or only partly:**

* *All (or K of the trusted) witnesses colluding with the operator.* Then the
  quorum proves nothing. The quorum is only as independent as the witnesses are.
  Pick witnesses with different owners, jurisdictions and infrastructure, and a
  K that is a real majority. Forelock has no way to know whether witnesses are
  independent.
* *Key compromise.* A stolen witness key lets the thief cosign anything in that
  witness's name; a stolen log key lets the thief sign checkpoints for trees of
  their choosing (witnesses will only cosign those that extend the real history,
  but a thief can start a *new* origin that no witness follows). There is no
  revocation or rotation protocol yet: retire a key by publishing a new one.
  Verifiers pin keys out of band, so an attacker who can substitute the verifier's
  pinned keys defeats everything.
* *Clock trust.* A witness timestamp is that witness's own clock. A witness whose
  clock is wrong, or an operator of a witness who lies about time, moves the
  "witnessed no later than" time. The K-th earliest rule means that K-1 early
  liars are not enough, but K are. Witnesses accept the first checkpoint they see
  on trust.
* *Before the witness began.* A witness cannot vouch for anything before it first
  saw the log. History earlier than a witness's first cosignature is not covered
  by that witness.
* *Witness availability.* Witnesses are best effort. If fewer than K are reachable,
  new proofs cannot reach the quorum. This is a delay, not a loss of integrity,
  and the log keeps accepting entries.
* *A restored witness.* If a witness's state is rolled back from a backup it can be
  led to cosign a history that contradicts what it signed after the backup.
  Witnesses must not run from old backups (see witnesses.md).
* *Everything that was true before:* authorship, the validity of anchored
  signatures, legal admissibility, confidentiality of guessable content, and the
  cryptographic assumptions below are unchanged.

**External checkpoint feeds** (`forelock feed`, [external-anchoring.md](external-anchoring.md))
are a second, independent defence: once a checkpoint is committed to a public git
history the operator does not control alone, the operator cannot show a
different tree for that size. The commit time is the host's, not a proof of time
by itself.

## What dual signing adds, and what it does not

A log can sign every checkpoint with **both** ML-DSA-65 (lattice based) and
SLH-DSA-SHAKE-128s (hash based, FIPS 205), under two separate keys
(`forelock log init --dual`, or `forelock log upgrade --dual`; format in
[proof-format.md](proof-format.md) section 14). A verifier that pins both keys and
passes `--require-both` accepts a proof only if both signatures verify.

**Adds:**

* *Authenticity of checkpoints if one scheme breaks.* ML-DSA rests on lattice
  assumptions, SLH-DSA only on the security of the SHAKE256 hash function. To forge
  a dual-signed checkpoint an attacker must forge both, so the signature stays
  trustworthy while either assumption holds. This is defence in depth for the
  signature on the checkpoint, the one place where Forelock depends on a
  public-key scheme that is young.
* *No replay under another key set, no silent downgrade.* Both signatures cover
  bytes that name both public-key fingerprints. Relabelling a checkpoint to name
  other keys invalidates both signatures. Because the ML-DSA signature of a dual
  checkpoint also covers the dual bytes, removing the second signature (and the
  binding) leaves a checkpoint whose first signature no longer verifies. A verifier
  that did not ask for both signatures will still accept an honestly single-signed
  proof; `--require-both` is what turns "no second signature" into a failure.
* *An upgrade path that keeps old evidence.* Proofs made before an upgrade stay
  valid single-signed evidence; they cannot satisfy `--require-both`, which is
  honest: their checkpoint never had a second signature.

**Does not fix:**

* *The single-operator trust gap.* Both keys belong to the same operator, usually
  in the same directory on the same machine. Whoever controls the log can sign
  anything with both. Independent witnesses, not a second signature, address this.
* *Backdating.* The checkpoint timestamp is still the operator's claim. Two
  signatures over a false time are two signatures over a false time. Use witnesses
  and OpenTimestamps for a time bound that does not rely on the operator.
* *Key compromise.* A stolen `log.key` and `slh.key` together let the thief sign
  checkpoints for trees of their choosing; stealing one of them is not enough to
  forge a dual-signed checkpoint, which is the point, but both live in the log
  directory, so one stolen copy of it yields both. The log server needs both at
  run time and the CLI has no way to keep them apart. There is still no
  revocation or rotation.
* *Anything that happens before the verifier pins the keys.* Dual signing helps
  only if the verifier obtained both public keys, or both fingerprints, out of band.
  An unpinned embedded SLH-DSA key proves nothing (the verifier says "NOT PINNED").
* *Witness and canary signatures.* Cosignatures by witnesses and the canary feed are
  still ML-DSA-65 only. A witness verifies only the ML-DSA signature of the
  checkpoint it cosigns. Dual-signing those is future work.
* *The hash functions.* SHA-256 (the Merkle tree and key fingerprints) and SHA3-256
  (artifact digests) are unchanged; SLH-DSA-SHAKE-128s adds SHAKE256 as an
  assumption, which is a different construction from SHA-256 but the same
  Keccak family as SHA3-256.
* *Security level.* The SLH-DSA half is NIST category 1 (128-bit), ML-DSA-65 is
  category 3. The pair is not weaker than the stronger half for forgery, but the
  hash-based half alone offers category 1.
* *Implementation risk.* Both come from the CIRCL library, which Forelock does not
  audit. A bug in CIRCL's SLH-DSA is a bug in the second signature; the known-answer
  tests pin it to NIST's ACVP vectors for this parameter set only.
* *Cost.* ~0.75 s to sign each dual checkpoint, about 11 KB more per proof with embedded keys.

## What OpenTimestamps adds, and what it does not

`forelock ots` ([external-anchoring.md](external-anchoring.md)) timestamps a
checkpoint's digest in the Bitcoin chain through OpenTimestamps calendar servers.
It is a third kind of evidence: it needs neither the log operator nor witnesses.

**Adds:** a confirmed Bitcoin attestation shows that the checkpoint (origin, size,
root, claimed timestamp) **existed no later than a Bitcoin block**. An operator who
backdates a checkpoint cannot also obtain an older Bitcoin timestamp for it, so this
bounds the real age of a checkpoint without trusting the operator's clock, and it
does so without having to trust any witness to be honest. It also pins the root for
that tree size: a different root for the same size has no such timestamp.

**Does not fix, or only partly:**

* *It is an upper bound on age, not the signing time.* The operator can still have
  signed earlier; and block times and calendar delays make it accurate to hours, not
  seconds.
* *Third-party services.* OpenTimestamps calendars are run by others. They can go
  away or refuse to stamp (availability), and a pending timestamp is lost if its
  calendar loses the aggregation data before you `upgrade`. They cannot backdate.
  Upgrading and keeping the completed `.ots` removes the dependency on them.
* *Bitcoin is verified by you or not at all.* Forelock does not check proof of work or
  header chains. By default it only reports the merkle root the path commits to and
  says it is "not independently checked against Bitcoin". Confirmation needs a block
  header or merkle root you obtained from your own node (`--block-header-file`,
  `--bitcoin-merkle-root`). `--explorer` asks a web service instead and so adds trust
  in that service (and in your connection to it); it is opt-in and loudly flagged.
* *The digest does not cover the log signature.* An `.ots` file shows that these
  checkpoint bytes existed, not that the log key signed them. Pin the log key as for
  any proof.
* *Quantum assumptions.* The evidence rests on SHA-256 and on the cost of rewriting
  Bitcoin's block-header chain (proof of work). That does not depend on a signature
  scheme, but Bitcoin as a whole also uses ECDSA and Schnorr signatures, which a
  large quantum computer could forge. Forging transactions does not rewrite the
  header chain; rewriting recent history would require out-computing the honest
  miners, a different and costlier attack. That is a reasoned caveat, not a proof:
  the guarantee is only as good as Bitcoin's consensus, its mining distribution, and
  SHA-256 remaining sound, and it gets stronger the more blocks are built on top of
  the attested one.
* *Unevaluated operations.* The `.ots` format allows SHA-1, RIPEMD-160, Keccak-256 and
  reverse operations; Forelock does not evaluate them and reports any branch through
  one as unverified rather than trusting it.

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
* **SLH-DSA-SHAKE-128s (FIPS 205)** unforgeability, via CIRCL, only for logs in dual
  mode: it rests on the second-preimage-type properties of SHAKE256, not on lattices.
  With both signatures required, forging a checkpoint needs both assumptions to fail.
* **OpenTimestamps and Bitcoin** (only if you use `forelock ots`): SHA-256 for the
  timestamp's hash path, and Bitcoin's proof-of-work chain for the "no later than"
  bound. See "What OpenTimestamps adds, and what it does not" for the caveats,
  including that Bitcoin's own transaction signatures are not post-quantum.
* **RFC 6962 Merkle tree** second-preimage resistance, provided by the 0x00 /
  0x01 domain-separation prefixes.
* **Canonical serialization.** Entries and checkpoints are hashed or signed as
  exact byte strings (see [proof-format.md](proof-format.md)); there is no JSON
  canonicalization ambiguity.

Forelock contains no code that attacks or breaks any cryptographic scheme.

## Private key files on Windows

On Windows `forelock log init` and `log upgrade` restrict the log folder to the
account that runs them: one access rule, full control for that user, inherited by
the key files, and cut off from the rules of the parent folder. SYSTEM and the
Administrators group can still take over any file, as on any Windows machine.
If the rules cannot be set, or a folder you point `log serve` or `anchor --dir`
at lets other accounts in, Forelock warns. This covers log folders only: witness
and canary keys, and logs made by an older version, are not changed. The
paragraph below describes what applies to those.

On Linux and macOS Forelock writes private keys (`log.key`, `slh.key`,
`witness.key`, `canary.key`) and the witness `state.json` with mode 0600, so
only the owner can read them. **Windows does not enforce Unix mode bits**: a
file created with mode 0600 reports `-rw-rw-rw-` there, and access is decided
by the NTFS ACLs of the containing folder. Apart from the log folder (above),
Forelock does not change ACLs.
On Windows, keep log, witness and canary directories inside a folder only
your account can read (your user profile is normally private to you and
administrators), do not place them in shared or synced folders, and do not
rely on the file mode. The tests skip their file-mode assertions on Windows
for this reason.

## One writer per log or witness folder

A log folder has one writer: opening it for writing takes an operating system
lock on the file `lock` inside it, and a second process is refused. A witness
folder is locked the same way while `witness serve` runs (`witness status` reads
it without the lock). The lock does not stop someone from copying the folder and
running the copy elsewhere, which is the case described in
[witnesses.md](witnesses.md). The lock is
advisory: it stops other Forelock processes, not a person or program that edits
the files directly, and it may not hold on network file systems.

## Access to the log server

`forelock log serve --token-file` requires a bearer token to append; reads are
public. `forelock witness serve --token-file` does the same for cosign requests;
the same limits apply, and a token only decides who may ask a witness, never what
it signs. The token only limits who can append: it is not part of any proof and
says nothing about who made an entry. The server has no TLS of its own, so
without a TLS proxy a token can be read on the network. Rate limits are per TCP
peer address and ignore forwarding headers; they slow a single noisy client and
are no defence against many addresses.

## Still out of scope (as of Phase 2)

Dual-signing witness cosignatures and the canary feed with SLH-DSA, verifying Bitcoin block headers and proof of work inside Forelock (OpenTimestamps
attestations are confirmed only against data the verifier supplies), calling
`anchor.OTS` from the log server, TLS in the servers themselves,
key rotation and revocation, witness discovery, and independent security audit.

## The canary

The [canary](canary.md) is a separate, informational feed. It does not affect the
evidence in a proof. Its level is a human-curated summary of public sources, not a
measurement and not a guarantee; its own trust assumptions are the maintainers'
curation and the pinned signing key.
