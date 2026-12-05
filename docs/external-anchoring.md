# External anchoring

Witnesses ([witnesses.md](witnesses.md)) are one defence against a log operator
who rewrites history or backdates checkpoints. The other is to **publish
checkpoint roots to an append-only public medium** that the operator does not
control alone. Once a root is there, the operator can neither deny signing it nor
show a different tree for the same size.

## The `Anchorer` interface

`pkg/anchor` defines

```go
type Anchorer interface {
    Name() string
    Publish(ctx context.Context, cc witness.CosignedCheckpoint) (location string, err error)
}
```

`Publish` records a (cosigned) checkpoint and returns where it went; publishing
the same checkpoint twice is not an error. A new medium is a new implementation
of this interface. Nothing in the log, the witnesses or the proof format changes.

## The git checkpoint feed (implemented)

`GitFeed` appends one signed checkpoint line per run to
`checkpoints-feed/<origin>.jsonl` (see proof-format.md, section 12 for the record
format). It does **not** run git. A repository is the append-only medium because
its history is public, replicated by every clone, and, on a host with branch
protection, cannot be rewritten by the log operator.

Rules enforced when appending (and re-checked by `forelock feed verify`):

* the checkpoint must be signed by the pinned log key;
* its origin must match the file's;
* the tree size and timestamp may not decrease;
* the same size with a different root is refused as **equivocation**
  (`ErrFeedConflict`): that is the whole point, so the command fails loudly;
* re-publishing the same tree head only adds a line if it brings new witness
  cosignatures.

```sh
forelock feed append --server https://log.example --pubkey log.pub   # writes checkpoints-feed/<origin>.jsonl
forelock feed verify checkpoints-feed/forelock-log%2F0123456789abcdef.jsonl --pubkey log.pub
```

A GitHub Action that commits the feed on a schedule, from a repository the log
operator does not administer alone, is the intended deployment:

```yaml
name: checkpoint-feed
on:
  schedule: [{ cron: "17 * * * *" }]
  workflow_dispatch:
permissions:
  contents: write
jobs:
  feed:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-go@v5
        with: { go-version-file: go.mod }   # or download a release binary
      - run: go build -o forelock ./cmd/forelock
      - run: ./forelock feed append --server "$LOG_URL" --pubkey log.pub
        env: { LOG_URL: "${{ vars.FORELOCK_LOG_URL }}" }
      - run: |
          git config user.name "checkpoint-feed"
          git config user.email "checkpoint-feed@users.noreply.github.com"
          git add checkpoints-feed
          git diff --cached --quiet || git commit -m "Record checkpoint" && git push
```

(This workflow is documentation, not shipped in `.github/workflows/`; it has not
been run.)

What the feed gives you: anybody who clones the repository holds a copy of every
checkpoint root the log signed up to that time, with the hosting platform's commit
times and every clone's copy as independent evidence. What it does not: git
commit dates are set by the committer, so the feed shows **order** and
**non-equivocation** convincingly, but the time of a record is only as good as
the host's own record of when the commit was pushed.

## OpenTimestamps (implemented; stamping tested against real calendars)

[OpenTimestamps](https://opentimestamps.org/) (OTS) timestamps a hash by sending
it to a **calendar server**, which aggregates many hashes into a Merkle tree and
commits the root to a Bitcoin transaction. Forelock stamps one value per
checkpoint and keeps the receipt as a sidecar file. On 2026-12-04 `forelock ots
stamp` was run from a Windows 11 PC against the four default public calendars
(a.pool.opentimestamps.org, b.pool.opentimestamps.org, a.pool.eternitywall.com
and ots.btc.catallaxy.com): all four accepted the stamp and `forelock ots verify`
reported it as pending, as expected. On 2026-12-05 `ots
upgrade` fetched Bitcoin attestations from all four, and `ots verify` confirmed
the one for block 978715 against that block's merkle root as published by a
public block explorer (not a node of our own). The point is to answer "I
still trust your log operator's clock": a verifier can get a lower bound on when a
checkpoint existed that does not depend on the operator, on the witnesses, or on
Forelock.

OpenTimestamps and its calendars are **third-party services**, run by people who
are not Forelock's maintainers. Forelock's code speaks their public protocol; it
does not vouch for them.

### What is stamped

The SHA-256 of the checkpoint's canonical bytes (proof-format.md, section 4): the
tag line, origin, tree size, root hash and timestamp. It does **not** include the
log's signature (the signature is a statement about those same bytes and is checked
separately with `--pubkey`). The sidecar is named `<digest hex>.ots`, so a
checkpoint and its timestamp find each other without any index. The file format
and the exact digest are specified in proof-format.md, section 13.

Following the reference client, Forelock does not send the digest itself to the
calendar. It sends `SHA-256(digest || nonce)` for a fresh random 16-byte nonce that
stays in the `.ots` file. The calendar learns nothing about what it timestamps; the
nonce is part of the hash path, so verification is unaffected.

### The pieces

* `pkg/ots`: the `.ots` format (magic header, version 1, SHA-256 file hash, the
  timestamp tree with append, prepend, sha256 and hexlify operations, pending and
  Bitcoin attestations), the calendar client (`POST /digest`,
  `GET /timestamp/<commitment>`), stamping, upgrading, and the hash-path check.
  It is a small self-contained implementation using only `crypto/sha256`. It
  parses SHA-1, RIPEMD-160, Keccak-256 and reverse operations so a file stays
  intact, but does not evaluate through them: such a branch is **reported as
  unverified**, never skipped silently. Calendar-written proofs only use append,
  prepend and sha256.
* `anchor.OTS`, an `Anchorer`: `Publish` stamps the checkpoint with a time limit per
  calendar (calendars are contacted concurrently), requires at least
  `MinOK` of them to accept, and writes `<dir>/<digest>.ots` atomically. Publishing
  the same checkpoint again does nothing. `anchor.Async` wraps any `Anchorer` so
  `Publish` returns at once and a slow or unreachable calendar can never delay a
  log append.
* `forelock ots stamp | upgrade | verify` and `forelock verify --ots`.

```sh
forelock ots stamp                       # latest checkpoint of ./forelock-log -> ots-anchors/<digest>.ots
forelock ots stamp cp.json --pubkey log.pub   # a checkpoint file, .qproof or feed instead
forelock ots upgrade ots-anchors/        # later: fetch completed proofs (hours, not seconds)
forelock ots verify ots-anchors/<digest>.ots --checkpoint proof.qproof --pubkey log.pub
forelock ots verify FILE.ots --checkpoint proof.qproof --block-header-file block.hdr
forelock verify contract.txt contract.txt.qproof --pubkey log.pub --ots FILE.ots --block-header-file block.hdr
```

`stamp` writes a **pending** proof: the calendar has the commitment but Bitcoin has
not confirmed it yet. `upgrade` asks each calendar named in a pending attestation
for the completed proof and, where there is one, replaces that pending attestation
with the Bitcoin attestation. If nothing has completed the file is left untouched.
Without `--calendar`, `stamp` submits to the public aggregators listed in
`ots.DefaultCalendars` (the reference client's list: `a.pool.opentimestamps.org`,
`b.pool.opentimestamps.org`, `a.pool.eternitywall.com`, `ots.btc.catallaxy.com`;
these may change or disappear, and I could not reach any of them to confirm they
are currently up). `--calendar URL` (repeatable) replaces that list.

`upgrade` reads calendar URLs out of the file, which is untrusted input, so it only
contacts calendars matching `*.calendar.opentimestamps.org`,
`*.calendar.eternitywall.com` or `*.calendar.catallaxy.com` (https, no port), plus
whatever you add with `--calendar`. Any other pending attestation is reported as
"skipped". This stops a crafted `.ots` file from making `upgrade` send requests to
arbitrary hosts. Redirects are followed only to https on the same host, responses
are limited to 10,000 bytes, and server text is sanitised before it is printed.

### How verification treats Bitcoin

`forelock ots verify` parses the file, recomputes the hash path from the checkpoint
digest to every attestation (using only SHA-256 and byte concatenation), and reports
each one:

* **pending at a calendar URL**: nothing is anchored in Bitcoin yet;
* **Bitcoin block height H**: the path commits to this **merkle root** (printed in
  the byte order explorers and `bitcoin-cli` use). That root is what the proof
  *claims* the block's header contains.

A Bitcoin attestation is **not trusted by default**. Without more input the output
says "not independently checked against Bitcoin" and claims no time. To confirm it you
must bring Bitcoin data you obtained yourself:

* `--block-header-file FILE`: the 80-byte block header (raw or hex, for example
  `bitcoin-cli getblockheader <hash> false`) from **your own node**. Forelock
  compares the header's merkle root with the path's and takes the block time from
  the header;
* `--bitcoin-merkle-root HEX` or `HEIGHT:HEX`: just the merkle root. With `HEIGHT:`
  the attestation's height must match too; without it the height remains the
  proof's unchecked claim and no block time is available;
* `--explorer URL` (opt-in, no default): ask an Esplora-compatible block explorer
  API (`GET /block-height/<h>`, `GET /block/<hash>`) for the block at the
  attestation's height. This **adds trust in that service**: it, or anyone who can
  alter its answers to you, can make a false timestamp look confirmed. Forelock
  says so on stderr every time. No explorer is hard-coded anywhere, and the
  explorer code has been tested only against a local fake of that API.

Only when a Bitcoin attestation was confirmed this way does the tool print
`checkpoint existed no later than <block time or height>`. If you supplied data and
none of it matches, the command fails (exit status 1). Pending or unchecked files
print their status and no time bound.

Forelock does **not** validate block headers itself: it does not check proof of
work, header chains or that a header you hand it belongs to the best chain. That
is exactly what "from your own node" means.

### What an OpenTimestamps attestation proves

If a Bitcoin attestation is confirmed against a genuine block, then:

* the checkpoint's canonical bytes (hence its origin, tree size, root and claimed
  timestamp) **existed no later than that block**, because a hash committed into a
  Bitcoin block cannot have been computed from data that did not yet exist. This
  bound does not depend on the log operator, on witnesses, or on the calendar's
  honesty: the calendar could only have failed to include the hash, not backdated it;
* the checkpoint root cannot later be replaced by a different root for the same size
  without the new one lacking such a timestamp. Combined with the feed, a log that
  signed two roots for a size cannot hide it.

### What it does not prove

* **Not when the checkpoint was made.** It is an upper bound on its age (a *no later
  than*). The operator may have signed it much earlier; the checkpoint's own timestamp
  is still the operator's claim.
* **Not the time to the second.** A block's time is set by its miner and is only
  roughly accurate (consensus allows it to run ahead of true time by up to about two
  hours); a calendar needs hours to confirm a commitment. Treat the bound as
  "around that block", not a precise instant.
* **Not that the log is honest or that its entries are true**, and nothing about
  the artifacts beyond what the log proof already says.
* **Not availability.** If you lose the `.ots` file, or calendars lose the
  aggregation data before you `upgrade` a pending file, the timestamp is gone. Run
  `upgrade` soon after the Bitcoin block (and keep the upgraded file; it is
  self-contained and needs no calendar to verify).
* **Not that the checkpoint was signed by the log key.** The digest does not cover
  the signature. Pin the key with `--pubkey` as for any proof. `ots verify` only
  checks the signature when you give it `--checkpoint` and `--pubkey`.

### Quantum assumptions (a caveat, not a guarantee)

The timestamp relies on SHA-256 (collision and second-preimage resistance of the
path, and the double SHA-256 hashing inside Bitcoin) and on the Bitcoin block-header
chain being expensive to rewrite: proof of work. That is the kind of evidence that
the post-quantum project goal asks for, and it does not rely on a signature scheme.

But Bitcoin as a system is not signature-free: transactions are authorised with
ECDSA and Schnorr signatures, which a large quantum computer could forge. A forged
transaction does not rewrite the block header chain, so it does not by itself change
what a block commits to. Rewriting recent chain history would still mean redoing
proof of work faster than the honest miners, a different and much costlier attack
than forging signatures, and quantum computers are not known to give an advantage
there beyond a quadratic speedup in the hash search (Grover) that honest miners
benefit from as well. That is an argument I find reasonable, not a proof: a future
break of Bitcoin's economics or consensus, a very large mining-power imbalance, or a
weakness in SHA-256 would weaken this evidence, and the older a confirmed block is
(the more work built on top) the stronger the bound. Do not read "quantum-resilient"
as "unconditional".

### Failure handling and deployment

Calendar servers being down must not block appending (the same rule as for
witnesses): `ots stamp` is meant to be run from a cron job or a workflow, like the
feed, not inside the log's append path, and `anchor.Async` exists for programs that
want to stamp from inside one. `ots stamp` fails (exit 1) if fewer than
`--min-calendars` accepted, and writes nothing in that case. A sketch of a scheduled
job (documentation; it has not been run):

```yaml
      - run: ./forelock ots stamp --dir log-copy --out-dir ots-anchors
      - run: ./forelock ots upgrade ots-anchors
      - run: |
          git add ots-anchors
          git diff --cached --quiet || git commit -m "Stamp checkpoint" && git push
```

### Not built

Wiring `anchor.OTS` into `forelock log serve` (the library supports it through
`anchor.Async`, the server does not call it); stamping one value per hour rather
than per checkpoint; a verification mode that fetches and validates headers
itself; Litecoin and Ethereum attestations (parsed and ignored); proof bundle
version 3 with an embedded `external_anchors` array (the `.ots` is a sidecar, so old
verifiers ignore it).

The same shape fits other media: a second git feed on another host, a public
transparency log, or a newspaper-style publication of a checkpoint hash. Anything
that is public, append-only and independent of the log operator can be an
`Anchorer`.
