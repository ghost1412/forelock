# Forelock formats (versions 1, 2 and 3)

This document is the exact specification of everything a third party needs to
verify a Forelock proof without using any Forelock code: the entry and
checkpoint serializations, the Merkle tree, the signature, the `.qproof` bundle,
the on-disk log layout and the HTTP API.

Version 2 of the proof bundle adds witness cosignatures (sections 10 to 12).
Version 1 bundles stay valid and verifiable: they simply carry no
cosignatures. Version 3 adds an optional second checkpoint signature,
SLH-DSA, made by a log in dual-signing mode (section 14). Versions 1 and 2
verify exactly as before. Everything in sections 1 to 9 applies to all
versions unless stated.

All primitives are standard:

| Purpose | Primitive |
|---|---|
| Artifact digests | SHA-256 (FIPS 180-4) **and** SHA3-256 (FIPS 202) |
| Transparency log tree | RFC 6962 Merkle tree over SHA-256 (as restated in RFC 9162) |
| Checkpoint signature | ML-DSA-65 (FIPS 204), with a context string |
| Key fingerprint | SHA-256 of the raw public key |
| Witness cosignature | ML-DSA-65 (FIPS 204), with its own context string |
| Second checkpoint signature (optional, version 3) | SLH-DSA-SHAKE-128s (FIPS 205), with its own context string |

Conventions: "hex" means lowercase hexadecimal; "base64" means standard base64
with padding (RFC 4648 section 4); all JSON is UTF-8.

## 1. Digests

Every artifact is hashed twice, with unrelated hash families, so evidence
survives the weakening of either one and can be renewed by re-anchoring under a
new algorithm:

```json
{ "sha256": "<64 hex>", "sha3-256": "<64 hex>" }
```

What is hashed depends on the entry type:

| Entry type | Primary artifact (`digests`, `size`) | `signed_data` |
|---|---|---|
| `file` | the file's bytes | absent |
| `detached-signature` | the signature file's bytes (RSA, ECDSA, PGP, ... treated as opaque) | the bytes of the data the signature covers |
| `git-commit` | the raw commit object as printed by `git cat-file commit <hash>` (this includes the `gpgsig` header when the commit is signed) | absent |

`size` is the length in bytes of the hashed data.

## 2. Entries

An entry is JSON with these fields. Unknown fields are rejected by the server.

| Field | Type | Notes |
|---|---|---|
| `type` | string | `^[a-z0-9][a-z0-9-]{0,31}$`; `file`, `detached-signature` or `git-commit` |
| `label` | string, optional | free text, at most 256 bytes |
| `digests` | object | see section 1 |
| `size` | integer | at least 0 |
| `signed_data` | object, optional | `{ "digests": ..., "size": ... }`; required for `detached-signature`, forbidden otherwise |
| `metadata` | object, optional | string to string; at most 32 items; key `^[a-z0-9][a-z0-9_.-]{0,63}$` (at most 64 bytes), value at most 1024 bytes |

Labels and metadata values must be valid UTF-8 and must not contain control
characters (U+0000 to U+001F, U+007F). Git commit entries carry the metadata
keys `git_commit` (the commit's object id) and `git_signed` (`"true"` or
`"false"`).

Raw content never appears in an entry. A label is public: do not put secrets
in it.

### Entry canonical form

The Merkle leaf is computed over a canonical byte string, not over the JSON, so
no JSON canonicalization is needed. The canonical form is lines of
`name: value`, each terminated by a single `\n`, in exactly this order:

```
forelock-entry-v1
type: <type>
label: <label>                       (omitted if the label is empty)
size: <size, decimal>
sha256: <hex>
sha3-256: <hex>
signed-data-size: <decimal>          (only if signed_data is present)
signed-data-sha256: <hex>            (only if signed_data is present)
signed-data-sha3-256: <hex>          (only if signed_data is present)
meta.<key>: <value>                  (one line per metadata item, sorted by key, bytewise)
```

The first line is the literal `forelock-entry-v1` (no `name: ` prefix). Because
values cannot contain control characters, a value can never inject a line.

Example (a `file` entry):

```
forelock-entry-v1
type: file
size: 30
sha256: dbd0759389c51371eae4b7f159291c3038a1d65d12f698ce5e61fae5233185ee
sha3-256: f5f4a2965f5cda7f629673052ca1b144bbb8a9c15cdea1a2e413670bed00be2a
```

## 3. Merkle tree

The tree is the RFC 6962 section 2.1 tree over SHA-256:

```
leaf hash   = SHA-256(0x00 || entry canonical form)
node hash   = SHA-256(0x01 || left || right)
empty root  = SHA-256("")          (the empty byte string)
```

A tree of n > 1 leaves splits at k, the largest power of two smaller than n.
Inclusion proofs (audit paths) and consistency proofs are the ones defined in
RFC 6962 section 2.1.1 and 2.1.2. They are verified with the algorithms of
RFC 9162 sections 2.1.3.2 and 2.1.4.2. In JSON a proof is an array of hex
hashes, ordered as in the RFC; a leaf in a tree of size 1 has an empty array.

Leaf indices are zero-based.

## 4. Checkpoints

A checkpoint is the log's signed statement about its state:

```json
{
  "origin": "forelock-log/209bb66393507e78",
  "tree_size": 1,
  "root_hash": "<64 hex>",
  "timestamp": "2026-12-03T14:51:01Z",
  "signature": "<base64>"
}
```

* `origin` identifies the log: `^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$`.
* `timestamp` is UTC with whole-second precision. The log never lets it go
  backwards. It is the log operator's claim of when the checkpoint was made.
* `signature` is an ML-DSA-65 signature of the canonical form below.

### Checkpoint canonical form (the signed bytes)

Five lines, each terminated by `\n`:

```
forelock-checkpoint-v1
<origin>
<tree_size, decimal, no leading zeros>
<root_hash, 64 lowercase hex>
<timestamp, UTC, formatted YYYY-MM-DDTHH:MM:SSZ>
```

Example:

```
forelock-checkpoint-v1
forelock-log/209bb66393507e78
1
e2233e7f8b8bc1cc87e09a44a4cc3b88bb7075b80e8fc0558890afa96167853c
2026-12-03T14:51:01Z
```

### Signature

The signature is ML-DSA-65 as specified in FIPS 204 (the "pure" `ML-DSA.Sign`,
not HashML-DSA), with the **context string** `forelock-checkpoint-v1` (ASCII, 22
bytes) and the canonical form above as the message. The context separates
checkpoint signatures from every other use of the key. A signature is 3309
bytes. Signing is hedged (randomized); verification is deterministic.

## 5. Keys

An ML-DSA-65 public key is 1952 bytes (FIPS 204 `pkEncode`), a private key is
4032 bytes (`skEncode`). Key files are PEM-style text whose body is the raw
encoding, base64 wrapped at 64 columns (not PKCS#8 or SPKI):

```
-----BEGIN FORELOCK ML-DSA-65 PUBLIC KEY-----
...
-----END FORELOCK ML-DSA-65 PUBLIC KEY-----
```

The private key uses the label `FORELOCK ML-DSA-65 PRIVATE KEY` and is written with
file mode 0600.

The **fingerprint** of a public key is the hex SHA-256 of the raw 1952 public
key bytes. It identifies the log key in proofs.

## 6. The `.qproof` bundle

A `.qproof` file is a single JSON document:

```json
{
  "format": "forelock-proof",
  "version": 1,
  "entry": { "type": "file", "digests": { "sha256": "...", "sha3-256": "..." }, "size": 30 },
  "leaf_index": 0,
  "inclusion_proof": [],
  "checkpoint": {
    "origin": "forelock-log/209bb66393507e78",
    "tree_size": 1,
    "root_hash": "e2233e7f8b8bc1cc87e09a44a4cc3b88bb7075b80e8fc0558890afa96167853c",
    "timestamp": "2026-12-03T14:51:01Z",
    "signature": "<base64, 3309 bytes decoded>"
  },
  "log_key": {
    "fingerprint": "209bb66393507e78e0fd5efe6962163eb459ddcbb19cc2fda729719b570b3ed7",
    "public_key": "<base64, optional>"
  }
}
```

| Field | Meaning |
|---|---|
| `format`, `version` | must be `"forelock-proof"` and `1`, `2` or `3`. Readers reject other values and unknown fields. (The reference reader, Go's `encoding/json`, also accepts differently-cased field names and keeps the last of duplicate keys. Signatures cover canonical bytes, so this cannot make a false proof pass, but a second implementation should reject both.) |
| `entry` | the logged entry (section 2) |
| `leaf_index` | position of the entry's leaf in the tree |
| `inclusion_proof` | audit path from the leaf to `checkpoint.root_hash` |
| `checkpoint` | signed checkpoint (section 4); the proof is relative to its `tree_size` |
| `log_key.fingerprint` | fingerprint of the key that signed the checkpoint |
| `log_key.public_key` | optional embedded public key. **Convenience only**: it is as forgeable as the rest of the file and must never be the sole basis of trust. |
| `cosignatures` | versions 2 and 3, optional: witness cosignatures of `checkpoint` (section 10). A version 1 bundle that contains this field is rejected. |
| `slh_log_key` | version 3 only, and then required: `{"fingerprint": ..., "public_key": ...}` of the SLH-DSA key (section 14). Rejected in versions 1 and 2. |
| `checkpoint.key_binding`, `checkpoint.slh_signature` | version 3 only, and then required (section 14). Rejected in versions 1 and 2. |

### Verification algorithm

Inputs: the artifact (or, for a git commit, the repository), the `.qproof`
file, and optionally a trusted log public key.

1. Parse the bundle; reject unknown fields, wrong `format` or `version`.
2. Validate the entry (section 2 constraints).
3. Recompute the digests and size of the artifact from the file you hold, and
   require **both** digests and the size to equal the entry's. For
   `detached-signature` entries, do this for the signature and for the signed
   data. For `git-commit` entries, hash the raw commit object.
4. Compute the leaf hash from the entry's canonical form.
5. Check the inclusion proof: `leaf_index < tree_size` and the RFC 9162
   verification of the leaf hash against `checkpoint.root_hash`.
6. Choose the verification key. If a trusted key was supplied, its fingerprint
   must equal `log_key.fingerprint`; use it. Otherwise use the embedded key
   (after checking that it hashes to `log_key.fingerprint`) and report the
   result as **not independently verified**.
7. Verify the checkpoint signature (section 4) with that key.

8. For a version 3 bundle, check the second signature (section 14.5).

9. If the verifier requires a witness quorum of K (it was given a set of
   trusted witness public keys and K), count the distinct trusted witnesses
   whose cosignature of the checkpoint verifies (section 10). Fail unless the
   count is at least K. A verifier given no quorum does not evaluate
   cosignatures and must say so ("NOT WITNESSED: witnesses not required").

Success means: a log holding the stated key signed a checkpoint, dated
`checkpoint.timestamp`, whose tree contains an entry with the artifact's
digests; and, if a quorum was required, that K independent trusted witnesses
had also seen that tree. See [threat-model.md](threat-model.md) for what that
does and does not establish.

No step contacts a network or a server.

## 7. Log directory

`forelock log init` creates a directory with:

| File | Content |
|---|---|
| `log.json` | `{"version":1,"origin":"..."}`. Written last; its presence marks a complete log. |
| `log.key` | private key (section 5), mode 0600 |
| `log.pub` | public key (section 5): publish this |
| `entries.jsonl` | append-only; one entry (section 2) per line, in tree order |
| `checkpoints.jsonl` | append-only; one signed checkpoint (section 4) per line, oldest first |

Both `.jsonl` files are fsynced on every append. Entries are written and synced
before the checkpoint that covers them. A crash can therefore leave entries not
yet covered by a checkpoint (a new checkpoint is signed when the log is next
opened) or a torn last line (discarded when the log is opened, since it was
never acknowledged). A newly initialised log contains one checkpoint of tree
size 0 whose root is the empty-tree root.

`forelock log verify` rebuilds the tree from `entries.jsonl` and checks that every
checkpoint is correctly signed by `log.pub`, has the log's origin, commits to
exactly the first `tree_size` entries, never decreases in size or time, is
consistent with its predecessor (RFC 6962 consistency proof), and that the
newest checkpoint covers all entries.

A log directory must be opened for writing by one process at a time; Forelock
holds an operating system lock on the file `lock` in it.

## 8. HTTP API

All bodies are JSON; every error, including 404 and 405, is
`{"error": "<message>"}`. Request bodies are limited to 4 MiB.

A log server may require `Authorization: Bearer <token>` on `POST /v1/entries`
(`401` without a valid one), and may answer any request with `429` and a
`Retry-After` header in seconds when a client sends too many.

### `POST /v1/entries`

Request: `{"entries": [ <entry>, ... ]}` with 1 to 1000 entries; unknown fields
are rejected.

Response `200`:

```json
{
  "key_fingerprint": "<hex>",
  "public_key": "<base64>",
  "checkpoint": { "origin": "...", "tree_size": 7, "root_hash": "...", "timestamp": "...", "signature": "..." },
  "receipts": [ { "index": 6, "inclusion_proof": ["<hex>", "..."] } ]
}
```

One checkpoint is signed for the whole batch; `receipts[i]` belongs to
`entries[i]` and its proof is relative to that checkpoint. A client builds a
`.qproof` from each entry, receipt, the checkpoint and the key, and verifies it
(the `forelock` client does so before writing anything).

Errors: `400` malformed JSON, no entries, too many entries, invalid entry;
`413` body too large; `500` storage failure.

### `GET /v1/checkpoint`

`{"key_fingerprint": "...", "public_key": "...", "checkpoint": { ... }}`: the latest
signed checkpoint.

### `GET /v1/proof/{index}`

The same shape as the `POST` response, with a single receipt for entry `index`
relative to the latest checkpoint. `400` if `index` is not a non-negative
integer, `404` if it does not exist.

### `GET /v1/cosignatures?min_size=<n>&min_cosigs=<k>&index=<i>`

Only on a log started with witnesses. Returns the cosigned checkpoint with the
smallest tree size that is at least `min_size` (default 0) and has at least
`min_cosigs` (default 1) cosignatures from distinct witnesses:

```json
{
  "checkpoint": { "origin": "...", "tree_size": 7, "root_hash": "...", "timestamp": "...", "signature": "..." },
  "cosignatures": [ { "witness": "<hex fingerprint>", "timestamp": "...", "signature": "<base64>" } ],
  "receipt": { "index": 3, "inclusion_proof": ["<hex>"] }
}
```

`receipt` is present only if `index` was given: the inclusion proof of that
entry relative to the returned checkpoint. A client uses it to re-base a proof
onto a cosigned checkpoint when the checkpoint it was issued was superseded
before the witnesses cosigned it (witnesses cosign the newest checkpoint).
`404` with an error starting `no cosigned checkpoint` means "not yet, retry";
`404` starting `this log has no witnesses` means the log has none configured;
`400` for malformed parameters.

### `GET /v1/witnesses`

`{"witnesses": [ {"url": "...", "key_fingerprint": "...", "cosigned_size": 7,
"last_success": "...", "last_error": "...", "consecutive_failures": 0} ]}`:
the state of each configured witness, including why the last attempt failed.

### `GET /v1/consistency?old=<n>&new=<m>`

`{"old": n, "new": m, "proof": ["<hex>", ...]}`: the RFC 6962 consistency proof
between tree sizes `n` and `m`. Requires `0 < n <= m <=` current tree size,
otherwise `400`. A client that holds checkpoints of sizes `n` and `m` verifies
the proof against their root hashes (RFC 9162 section 2.1.4.2).

## 9. Versioning

`forelock-proof` version 1 is sections 1 to 9. Version 2 is version 1 plus the
optional `cosignatures` array: the bundle, entry, checkpoint and Merkle formats
are unchanged, so a Phase 1 verifier still understands every field of a
version 2 bundle except `cosignatures` and rejects the file only because of the
version number. A bundle is written as version 2 only when cosignatures are
attached (`forelock anchor --wait-witnesses`); otherwise it stays version 1.

Version 3 is a bundle whose checkpoint is dual-signed (section 14). It is
written only when the log's checkpoint carries a second signature, and may
also carry cosignatures. A version 3 bundle is not a version 2 bundle with
extra fields: its checkpoint signature covers different bytes (the dual
canonical form), so older verifiers must not, and do not, accept it. Bundles
made by a log without dual signing are byte-for-byte what they were.

Any further incompatible change (new hash algorithm, new signature scheme) will
use a new `version` and new canonical-form tags, so old and new
evidence can never be confused.

## 10. Witness cosignatures

A witness is an independent party with its own ML-DSA-65 key (section 5 format,
fingerprint as in section 5). It attests: "I saw this tree head at this time,
and it extends every tree head I cosigned before." A cosignature is:

```json
{
  "witness": "<hex fingerprint of the witness key>",
  "timestamp": "2026-12-03T14:51:03Z",
  "signature": "<base64, 3309 bytes decoded>"
}
```

* `witness` only helps a verifier pick the right trusted key. It is never
  trusted by itself: a cosignature counts only if it verifies under a trusted
  key whose fingerprint equals `witness`.
* `timestamp` is the witness's own clock when it observed the checkpoint, UTC,
  whole seconds. It is independent of the log's `checkpoint.timestamp`.

### Cosignature canonical form (the signed bytes)

Five lines, each terminated by `\n`:

```
forelock-cosignature-v1
<origin>
<tree_size, decimal, no leading zeros>
<root_hash, 64 lowercase hex>
<witness timestamp, UTC, formatted YYYY-MM-DDTHH:MM:SSZ>
```

Example:

```
forelock-cosignature-v1
forelock-log/209bb66393507e78
1
e2233e7f8b8bc1cc87e09a44a4cc3b88bb7075b80e8fc0558890afa96167853c
2026-12-03T14:51:03Z
```

The signature is ML-DSA-65 (pure `ML-DSA.Sign`) with the **context string**
`forelock-cosignature-v1` (ASCII, 23 bytes). The context differs from the
checkpoint context (`forelock-checkpoint-v1`), so a cosignature never verifies
as a checkpoint signature and vice versa, even if a key were reused.

The log's own checkpoint signature and timestamp are deliberately **not**
covered: a cosignature is about the tree head (origin, size, root) and the
witness's time of observation. The log's signature on the checkpoint is
verified separately (section 6, step 7).

### Counting a quorum

Given a checkpoint, the cosignatures in the bundle and a set of trusted witness
public keys, the count is the number of **distinct trusted keys** (by
fingerprint) that have at least one valid cosignature of exactly that
checkpoint's `(origin, tree_size, root_hash)`. Consequently:

* several cosignatures by one witness count once (its earliest valid
  `timestamp` is used);
* cosignatures by keys that are not trusted, with invalid signatures, or for
  another tree head are ignored;
* listing the same trusted key twice does not raise the number of witnesses;
* a quorum K larger than the number of distinct trusted keys is an error, not
  a pass.

The reported "witnessed no later than" time is the K-th earliest valid witness
`timestamp`: the time by which K independent witnesses had all seen the
checkpoint.

### What a witness checks before it signs

1. The checkpoint is signed by the one log key the witness was set up with, and
   has the origin it follows (fixed at setup, or by the first checkpoint).
2. The checkpoint is not dated more than 10 minutes ahead of the witness's own
   clock.
3. Against its stored state (the last checkpoint it cosigned):
   * a smaller tree size is refused (stale);
   * the same size with a different root is refused (split view); the same size
     with the same root returns the stored cosignature unchanged;
   * a larger size needs a valid RFC 6962 consistency proof from the stored
     size and root (nothing is needed from the empty tree), and a timestamp not
     earlier than the stored checkpoint's;
4. The new state is written durably (temporary file, fsync, rename, directory
   fsync) **before** the cosignature is returned.

The witness keeps only its latest cosigned checkpoint and cosignature
(`state.json`).

## 11. Witness HTTP API

All bodies are JSON; every error, including 404 and 405, is
`{"error": "<message>"}`. Request bodies are limited to 1 MiB.

### `POST /v1/cosign`

Request:

```json
{
  "checkpoint": { "origin": "...", "tree_size": 7, "root_hash": "...", "timestamp": "...", "signature": "..." },
  "consistency_proof": ["<hex>", "..."]
}
```

`consistency_proof` is the RFC 6962 proof from the witness's last cosigned size
to `checkpoint.tree_size`; it is an empty array when the witness has no state,
when its last size was 0, or when the sizes are equal. Unknown fields are
rejected. Response `200`: `{"cosignature": { ... }}`.

Errors: `400` malformed JSON; `405`; `409` a refusal that is evidence about the
log (inconsistent with the stored checkpoint, stale, or dated too far in the
future); `413` body too large; `422` an invalid checkpoint (not signed by the
pinned log key, another origin, malformed proof); `500` the state could not be
stored.

### `GET /v1/state`

```json
{
  "origin": "forelock-log/209bb66393507e78",
  "log_key_fingerprint": "<hex>",
  "witness": { "key_fingerprint": "<hex>", "public_key": "<base64>" },
  "state": { "checkpoint": { ... }, "cosignature": { ... } }
}
```

`origin` and `state` are absent until the first cosignature (`origin` is present
earlier if it was configured). A log uses this to learn the witness's key and
current size.

## 12. Witness directory and checkpoint feed

`forelock witness init` creates a directory with `witness.json` (version and
optional pinned origin, written last), `witness.key` (private key, mode 0600),
`witness.pub` (publish this), `log.pub` (the one log key followed) and, after
the first cosignature, `state.json` (mode 0600).

A log started with witnesses stores each verified cosignature in
`cosignatures.jsonl` in its directory: one JSON line per cosignature,
`{"checkpoint": <signed checkpoint>, "cosignature": <cosignature>}`, append-only
and fsynced.

`forelock feed append` appends records to a git-tracked checkpoint feed,
`checkpoints-feed/<origin>.jsonl`, where `/` in the origin is written `%2F`,
`:` is written `%3A` and `%` is written `%25`. One record per line:

```json
{
  "format": "forelock-checkpoint-feed",
  "version": 1,
  "log_key_fingerprint": "<hex>",
  "checkpoint": { ... },
  "cosignatures": [ { ... } ]
}
```

A feed file is valid if every line parses strictly, every checkpoint is signed
by the trusted log key, the origin never changes, and tree sizes and timestamps
never decrease; two lines for the same size must carry the same root (a
different root would be proof that the log equivocated). See
[external-anchoring.md](external-anchoring.md).

## 13. OpenTimestamps sidecar

`forelock ots stamp` timestamps a checkpoint with [OpenTimestamps](https://opentimestamps.org/)
and stores the receipt next to it; the `.qproof` format is unchanged (old verifiers
ignore the sidecar).

* **Stamped value:** the SHA-256 of the checkpoint canonical form of section 4
  (the bytes that are signed, including the final newline). The signature is not
  part of it.
* **File name:** `<that digest in lowercase hex>.ots`, conventionally in `ots-anchors/`.
* **File content:** a standard OpenTimestamps detached timestamp file, version 1
  (header magic `00 4f 70 65 6e 54 69 6d 65 73 74 61 6d 70 73 00 00 50 72 6f 6f 66 00 bf 89 e2 e8 84 e8 92 94`,
  then the version `01`, the file hash operation `08` (SHA-256), the 32-byte digest and the
  timestamp tree). Forelock writes the append / prepend / sha256 operations that
  calendars use, a pending attestation (tag `83 df e3 0d 2e f9 0c 8e`, payload: the
  calendar URL) and, once upgraded, a Bitcoin attestation (tag `05 88 96 0d 73 d7 19 01`,
  payload: the block height as a varint). Any OpenTimestamps client can read the file.
* **Blinding:** the commitment sent to a calendar is SHA-256(digest || nonce) with a
  random 16-byte nonce that is part of the tree (`append <nonce>`, `sha256`).
* **Verification:** evaluate the tree from the digest. At a Bitcoin attestation the
  resulting 32 bytes must equal the merkle root of the header of block `height`, in
  the byte order of the 80-byte header (the reverse of the hex that explorers and
  `bitcoin-cli` print). The block's time is the header's `nTime`.

## 14. Dual-signed checkpoints (proof version 3)

A log can sign every checkpoint with **two** independent schemes, ML-DSA-65
(lattice based) and SLH-DSA-SHAKE-128s (hash based, FIPS 205). Both signatures
cover the same bytes, which name both public keys. A forger has to break both
schemes, so the checkpoint stays authentic while either one holds. Dual mode is
optional per log; a log without it behaves exactly as sections 4 to 9 describe.

### 14.1 Parameter set

**SLH-DSA-SHAKE-128s**: FIPS 205 parameter set "SHAKE-128s" (NIST security
category 1, "small" signatures), pure signing interface (`SLH-DSA.Sign`, not
HashSLH-DSA), hedged (randomized) signing. Sizes: public key 32 bytes, private
key 64 bytes, signature 7856 bytes.

Why this one:

* *"s" over "f".* Checkpoints are signed once per batch, not per request, and a
  signature travels in every proof. The "s" sets trade signing time for size:
  7856 bytes against 17088 bytes for SHAKE-128f.
* *SHAKE over SHA2.* The Merkle tree, the leaf and node hashes and the key
  fingerprints already use SHA-256. A signature built on SHAKE256 (Keccak) does not
  depend on SHA-256 at all, the same reasoning that makes entries carry both a
  SHA-256 and a SHA3-256 digest. The price is speed: SHA2-128s signs the same
  signature size about 2.8 times faster on hardware with SHA extensions.
* *Category 1.* This is 128-bit security, below ML-DSA-65 (category 3). Because
  a forger must break both signatures, the pair is at least as strong as the
  stronger one; the SLH-DSA half is there for its different assumption, not for
  a higher security level. Stateless, so there is no one-time-key state to lose,
  restore from a backup or reuse.

Measured on the development machine (4 vCPU Intel Xeon 2.3 GHz with SHA-NI,
Go 1.25, CIRCL v1.6.5, `go test -bench`, one core per operation):

| | sign | verify | key generation | signature |
|---|---|---|---|---|
| SLH-DSA-SHAKE-128s (used) | 0.75 s | 0.7 ms | 0.1 s | 7856 bytes |
| SLH-DSA-SHA2-128s | 0.27 s | 0.28 ms | 0.03 s | 7856 bytes |
| SLH-DSA-SHAKE-128f | 36 ms | 2.1 ms | 1.6 ms | 17088 bytes |
| ML-DSA-65 (for comparison) | 0.2 to 0.4 ms | not measured | not measured | 3309 bytes |

Under the Go race detector SHAKE-128s signing takes about 21 s (the detector
instruments CIRCL's pure-Go Keccak).

Consequences: a dual log spends ~0.75 s signing each checkpoint, one per
`POST /v1/entries` batch (up to 1000 entries), while holding the log's write
lock; so a dual log accepts about one batch every 0.75 s. A `.qproof` for one
entry with the keys embedded is 7.7 KB single-signed and 18.6 KB dual-signed;
with `--no-embed-key` it is 5.2 KB and 16.0 KB.

### 14.2 Keys

An SLH-DSA-SHAKE-128s public key is 32 bytes (FIPS 205 `PK.seed || PK.root`), a
private key 64 bytes (`SK.seed || SK.prf || PK.seed || PK.root`). Key files use
the same PEM-style layout as ML-DSA keys (section 5), body base64 at 64 columns:

```
-----BEGIN FORELOCK SLH-DSA-SHAKE-128s PUBLIC KEY-----
...
-----END FORELOCK SLH-DSA-SHAKE-128s PUBLIC KEY-----
```

The private key uses the label `FORELOCK SLH-DSA-SHAKE-128s PRIVATE KEY` and is
written with file mode 0600. The **fingerprint** is the hex SHA-256 of the raw
32 public key bytes, as for ML-DSA keys. An ML-DSA key file is never accepted
where an SLH-DSA one is expected, and the other way round.

### 14.3 Canonical bytes and contexts

Both signatures cover this exact byte string, seven lines each terminated by `\n`:

```
forelock-checkpoint-v2
<origin>
<tree_size, decimal, no leading zeros>
<root_hash, 64 lowercase hex>
<timestamp, UTC, formatted YYYY-MM-DDTHH:MM:SSZ>
key-ml-dsa-65: <64 lowercase hex: fingerprint of the ML-DSA-65 public key>
key-slh-dsa-shake-128s: <64 lowercase hex: fingerprint of the SLH-DSA public key>
```

The first five lines are the section 4 fields with the first line replaced by
`forelock-checkpoint-v2`. Example: the checkpoint of the checked-in test proof
`pkg/proof/testdata/v3.qproof`:

```
forelock-checkpoint-v2
forelock-log/620b20cba6b81294
1
da4a7637355b2287c9682c065508558703852fa6db0c54a0139a418940d8888c
2026-12-03T21:29:43Z
key-ml-dsa-65: 620b20cba6b81294eef1cba89355ee24d26b9df086f2aad007801e185616a377
key-slh-dsa-shake-128s: 8910b2bfa841244ace11e246250d0995e1ed9ce9c4ecd8a2c31c69a5abd48b01
```

Contexts (ASCII, FIPS 204 and FIPS 205 pure signing with these context
strings):

| Signature | Context string | Length |
|---|---|---|
| ML-DSA-65 over the dual bytes | `forelock-checkpoint-v2/ml-dsa-65` | 32 bytes |
| SLH-DSA-SHAKE-128s over the dual bytes | `forelock-checkpoint-v2/slh-dsa-shake-128s` | 41 bytes |

Both differ from the section 4 context `forelock-checkpoint-v1` and from the
cosignature context. Consequences:

* Because the fingerprints are signed, a signature cannot be replayed under a
  different key set: relabelling the bytes to name other keys invalidates both
  signatures.
* A dual checkpoint's ML-DSA signature is over different bytes from the
  checkpoint's version 1 form, so removing the second signature does not leave a
  valid single-signed checkpoint: a stripped checkpoint fails verification. The
  downgrade is detected, not silently accepted.
* Witness cosignatures (section 10) do not cover either signature, only
  `(origin, tree_size, root_hash, witness timestamp)`, so they are unaffected.
  Neither is the OpenTimestamps digest (section 13): it is the SHA-256 of the
  section 4 (version 1) canonical form of the same fields.

### 14.4 Wire and file formats

A dual-signed checkpoint is the section 4 object with two more fields:

```json
{
  "origin": "forelock-log/620b20cba6b81294",
  "tree_size": 1,
  "root_hash": "<64 hex>",
  "timestamp": "2026-12-03T21:29:43Z",
  "signature": "<base64, ML-DSA-65, 3309 bytes decoded>",
  "key_binding": {
    "ml_dsa_65": "<64 hex fingerprint>",
    "slh_dsa_shake_128s": "<64 hex fingerprint>"
  },
  "slh_signature": "<base64, SLH-DSA-SHAKE-128s, 7856 bytes decoded>"
}
```

`key_binding` and `slh_signature` are absent from single-signed checkpoints, so
their JSON is unchanged. `slh_signature` without `key_binding` is malformed.

A version 3 bundle (section 6) has `"version": 3`, that checkpoint, and
`slh_log_key` next to `log_key`:

```json
"log_key":     { "fingerprint": "<ML-DSA fingerprint>", "public_key": "<base64, optional>" },
"slh_log_key": { "fingerprint": "<SLH-DSA fingerprint>", "public_key": "<base64, 32 bytes, optional>" }
```

The strict parser enforces, for version 3: `key_binding` present and valid,
`slh_signature` exactly 7856 bytes, `slh_log_key` present, `log_key.fingerprint`
equal to `key_binding.ml_dsa_65`, `slh_log_key.fingerprint` equal to
`key_binding.slh_dsa_shake_128s`, and an embedded SLH-DSA key (32 bytes) hashing
to its fingerprint. For versions 1 and 2 it rejects any of these fields.

The log directory (section 7) gains two files when the log is dual:
`slh.key` (private key, mode 0600) and `slh.pub`. `log.json` is unchanged. The
HTTP API responses that carry a key (`KeyInfo`: `POST /v1/entries`,
`GET /v1/checkpoint`, `GET /v1/proof/{index}`) gain
`slh_key_fingerprint` and `slh_public_key` (base64) when the log is dual, and omit
them otherwise. Their `checkpoint` objects are dual-signed as above. A client
that rejects unknown JSON fields must be updated before it talks to a dual log.

### 14.5 Verification of a version 3 bundle

After the steps of section 6 up to the ML-DSA signature (which, for a dual
checkpoint, is verified over the section 14.3 bytes with context
`forelock-checkpoint-v2/ml-dsa-65`, and requires that the key's fingerprint
equal `key_binding.ml_dsa_65`):

* **Default:** if a trusted SLH-DSA key was supplied (`--pubkey-slh`), its
  fingerprint must equal `slh_log_key.fingerprint` (else failure) and the second
  signature must verify under it. If none was supplied but a key is embedded, the
  signature is verified under the embedded key and reported as **not pinned**.
  If neither exists the signature is reported as present but **not verified**.
  A signature that is checked and wrong is always a failure.
* **`--require-both`:** fails unless the bundle is version 3 *and* both the
  trusted ML-DSA key and the trusted SLH-DSA key were supplied *and* both
  signatures verify under them. Embedded keys never count.

`forelock verify` prints which signatures verified and, for each key, whether it
was pinned (supplied out of band) or only embedded.

### 14.6 Upgrading a log

`forelock log upgrade --dual --dir DIR` turns a single-key log into a dual one
without rewriting history. It generates the SLH-DSA key (`slh.key` 0600,
`slh.pub`) and appends **one new checkpoint** for the *current* tree (same size
and root, timestamp not earlier than the last), dual-signed. Every earlier line
of `checkpoints.jsonl` and all of `entries.jsonl` stay byte-for-byte unchanged:
older checkpoints remain ML-DSA-only, and proofs issued before the upgrade
remain version 1 or 2 and verify as before (they fail only `--require-both`).
Every checkpoint after the upgrade carries both signatures. The command is safe
to repeat after a crash (existing key files are reused) and refuses a log that is
already dual.

`forelock log verify` checks, for a log with `slh.pub`: every dual checkpoint
verifies under both published keys; no single-signed checkpoint follows a
dual-signed one (a downgrade is an error); the latest checkpoint is dual-signed.
A log whose latest checkpoint is dual-signed refuses to open without `slh.key`
instead of silently continuing single-signed.
