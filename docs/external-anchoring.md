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

## Adding OpenTimestamps (or similar) later: design notes, not implemented

[OpenTimestamps](https://opentimestamps.org/) timestamps a hash by aggregating it
into a Merkle tree whose root is committed to a Bitcoin transaction. Its
security rests on SHA-256 hash links and proof of work, so, unlike RSA or ECDSA
timestamp authorities, it is the kind of evidence that does not depend on the
signature schemes this project exists to survive. (Note that Bitcoin transactions
themselves use ECDSA; what matters for the timestamp is the block header chain,
which is hash-linked.) Forelock does not implement it, because calendar servers
and a Bitcoin node or explorer are third-party services, and this phase adds none.

A sketch of how it would fit:

1. **What to timestamp.** The SHA-256 of the checkpoint's canonical bytes
   (proof-format.md, section 4), after the log has signed it. One timestamp per
   checkpoint, or per hour, to keep calendar traffic low.
2. **An `OpenTimestamps` implementation of `Anchorer`.** `Publish` submits that
   digest to one or more calendar servers and stores the (initially incomplete)
   `.ots` receipt; a later `upgrade` step replaces it with the complete receipt
   once the Bitcoin block is confirmed.
3. **Where the receipt lives.** In a proof bundle version 3, as an optional
   `external_anchors` array, or as a sidecar `<proof>.ots` for the checkpoint. Old
   verifiers ignore sidecars; a new field needs a version bump
   (proof-format.md, section 9).
4. **Verification.** `forelock verify --ots` would recompute the checkpoint
   digest, check the receipt's hash path up to a Bitcoin block header, and require
   the header to be confirmed by a source the verifier trusts (their own node, or
   several block explorers), then report "existed no later than the block time".
5. **Failure handling.** Calendar servers being down must not block appending
   (the same rule as for witnesses): publish asynchronously and report failures.

The same shape fits other media: a second git feed on another host, a public
transparency log, or a newspaper-style publication of a checkpoint hash. Anything
that is public, append-only and independent of the log operator can be an
`Anchorer`.
