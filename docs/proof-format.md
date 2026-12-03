# Forelock formats (version 1)

This document is the exact specification of everything a third party needs to
verify a Forelock proof without using any Forelock code: the entry and
checkpoint serializations, the Merkle tree, the signature, the `.qproof` bundle,
the on-disk log layout and the HTTP API.

All primitives are standard:

| Purpose | Primitive |
|---|---|
| Artifact digests | SHA-256 (FIPS 180-4) **and** SHA3-256 (FIPS 202) |
| Transparency log tree | RFC 6962 Merkle tree over SHA-256 (as restated in RFC 9162) |
| Checkpoint signature | ML-DSA-65 (FIPS 204), with a context string |
| Key fingerprint | SHA-256 of the raw public key |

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
not HashML-DSA), with the **context string** `forelock-checkpoint-v1` (ASCII, 18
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
| `format`, `version` | must be `"forelock-proof"` and `1`. Readers reject other values and unknown fields. |
| `entry` | the logged entry (section 2) |
| `leaf_index` | position of the entry's leaf in the tree |
| `inclusion_proof` | audit path from the leaf to `checkpoint.root_hash` |
| `checkpoint` | signed checkpoint (section 4); the proof is relative to its `tree_size` |
| `log_key.fingerprint` | fingerprint of the key that signed the checkpoint |
| `log_key.public_key` | optional embedded public key. **Convenience only**: it is as forgeable as the rest of the file and must never be the sole basis of trust. |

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

Success means: a log holding the stated key signed a checkpoint, dated
`checkpoint.timestamp`, whose tree contains an entry with the artifact's
digests. See [threat-model.md](threat-model.md) for what that does and does not
establish.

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

A log directory must be opened for writing by one process at a time.

## 8. HTTP API

All bodies are JSON; every error, including 404 and 405, is
`{"error": "<message>"}`. Request bodies are limited to 4 MiB.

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

### `GET /v1/consistency?old=<n>&new=<m>`

`{"old": n, "new": m, "proof": ["<hex>", ...]}`: the RFC 6962 consistency proof
between tree sizes `n` and `m`. Requires `0 < n <= m <=` current tree size,
otherwise `400`. A client that holds checkpoints of sizes `n` and `m` verifies
the proof against their root hashes (RFC 9162 section 2.1.4.2).

## 9. Versioning

`forelock-proof` version 1 is this document. Any incompatible change (new hash
algorithm, new signature scheme, witness cosignatures) will use a new
`version` and new `forelock-*-v2` canonical-form tags, so old and new evidence can
never be confused.
