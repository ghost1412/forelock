# Witnesses

A single log operator controls the log key and the clock. That means a
Phase 1 proof is only as good as your trust in that operator: they could
backdate a checkpoint, or show different histories to different people (a
"split view"). Witnesses close that gap. A **witness** is an independent party
that watches a log and cosigns its checkpoints, but only if each new checkpoint
provably extends the one it cosigned before.

Everything here uses the primitives of the rest of the project: ML-DSA-65 for
signatures, SHA-256 for the Merkle tree. The exact bytes are in
[proof-format.md](proof-format.md), sections 10 to 12.

## The protocol in one page

1. The log appends entries and signs a checkpoint `(origin, tree_size, root_hash, timestamp)`.
2. For each new checkpoint the log sends every configured witness
   `POST /v1/cosign` with the checkpoint and a consistency proof (RFC 6962) from
   the size the witness last cosigned.
3. The witness checks:
   * the checkpoint is signed by the one log key it was set up with, with the
     origin it follows;
   * the checkpoint is not dated implausibly far in the future by the witness's own clock (10 minutes of slack);
   * the consistency proof shows the new tree extends the stored tree, and the
     timestamp has not gone backwards.

   It refuses anything else. In particular it refuses two different trees of the
   same size, and any history that does not extend what it already signed.
4. The witness writes the new checkpoint to disk (fsync, atomic rename), **then**
   returns a cosignature over `(origin, tree_size, root_hash, witness_timestamp)`.
5. The log verifies the cosignature and stores it in `cosignatures.jsonl` next to
   its checkpoints.
6. `forelock anchor --wait-witnesses` fetches the cosignatures into the proof,
   which becomes a version 2 bundle. `forelock verify --witness-key ... --quorum K`
   requires K distinct trusted witnesses to have validly cosigned.

A witness stores one checkpoint and one cosignature, nothing else. Witnesses
cosign the **newest** checkpoint; if the log moved on before a witness caught
up, the client re-bases the receipt onto the earliest later checkpoint that was
cosigned (`GET /v1/cosignatures?...&index=`), and checks the re-based proof
before using it.

## Trust model

What a quorum of K witnesses gives you:

| Attack by the log operator alone | Without witnesses | With a quorum of K trusted witnesses |
|---|---|---|
| Backdate: sign a checkpoint dated before it really existed | undetectable | the witnesses' own timestamps, from their own clocks, show when K of them saw it; the proof says "witnessed no later than" that time, and a witness refuses a checkpoint dated before the previous one. The log's own checkpoint timestamp is not covered by the cosignatures: rely on the witnessed time |
| Split view: show two different histories | undetectable from one proof | a witness never cosigns a second history of the same log, so two verifiers who require the same witness cannot be shown contradicting trees |
| Rewrite history after the fact | undetectable from one proof | the witnesses hold the old root and refuse the rewritten history |

What it does **not** give you (see [threat-model.md](threat-model.md)):

* If at least K of the witnesses you trust collude with the log operator, they
  can cosign anything. Choose witnesses run by parties with no common owner and
  no common interest, and prefer a quorum that is a real majority.
* A compromised witness key can sign anything until the key is retired. Keys are
  not rotated automatically; see "Operating a witness".
* The witness timestamp is that witness's clock. The "witnessed no later than"
  time is only as good as the clocks of the K-th earliest witnesses you trust.
* A witness only protects against a log it has actually followed from the start.
  The first checkpoint it sees is accepted on trust (the witness cannot know
  what it was never shown), so a log that was already lying to the witness
  before it started stays unproven for the period before.
* Witnesses are best effort. A witness that is down delays cosigning; it never
  blocks appending to the log. The log reports witness failures at
  `GET /v1/witnesses` and in its log output, and retries them.
* This is a design for a small set of independent operators, not a network with
  discovery, membership or incentives.

## Finding witnesses: a convention, not a registry

There is no registry, no directory and no automatic discovery: a verifier
decides which witnesses to trust and gets their keys by hand. To make that
workable, a log operator can publish a plain list somewhere they control, for
example a file in their repository or a page on their site:

```
log:      forelock-log/7a010d0f31cce639   (key fingerprint 7a010d0f31cce639d8e3...)
witness:  1acb8571aea306b4...   operator: Example Org   contact: witness@example.org
witness:  ...
```

A verifier then fetches each witness's `witness.pub` from its operator, compares
the fingerprint with the list, and passes the files with `--witness-key` and
`--quorum K`. Everything on the list is a claim by whoever published it; it is
trusted exactly as far as the channel it came over. Nothing here is signed or
checked by Forelock, and the list does not prove that the witnesses are
independent of the operator. Only you can judge that.

## Running a witness

You need the log's public key (`log.pub`) from the log operator, obtained over a
channel you trust, and the log's origin if you want to pin it.

```sh
# Create the witness: generates its own ML-DSA-65 key in ./forelock-witness
forelock witness init --log-pubkey log.pub          # add --origin NAME to pin one origin

# Serve it (binds to 127.0.0.1 by default; put a reverse proxy in front for remote use)
forelock witness serve --addr 127.0.0.1:8081

# See the key and the last checkpoint cosigned
forelock witness status
```

Publish `forelock-witness/witness.pub` (or its fingerprint, printed by `init` and
`status`) where verifiers can find it independently of any proof.

By default anybody who can reach the witness can ask for a cosignature, but only
a checkpoint signed by the pinned log key, consistent with the stored history,
is ever cosigned, so the only thing a stranger can do is waste a little CPU.
Request bodies are limited to 1 MiB. To restrict who may ask, give the witness a
file of tokens, one per line, and the log the matching token for each witness:

```sh
forelock witness serve --addr 0.0.0.0:8081 --token-file witness-tokens.txt
# on the log operator's side, a file with lines "URL TOKEN":
forelock log serve --witness https://witness.example.org --witness-token-file sent.txt
```

On an address other machines can reach, `witness serve` refuses to start without
`--token-file` unless you pass `--open-cosign`. Each client address is limited to
`--rate` cosign requests and `--read-rate` reads per second (0 turns a limit
off). The token only controls who may ask. It does not change what the witness
signs, and it is sent in the clear without TLS, so put a TLS reverse proxy in
front across a network; behind a proxy the limits apply to the proxy's address.

Operating notes:

* **Back up the directory, and never run two copies.** Two witness processes
  with the same key and diverging state could be manipulated into cosigning two
  histories. On one machine the folder is locked, so a second `witness serve` on
  it is refused; the lock cannot stop you running a copy of the folder somewhere
  else. A restore from an old backup rewinds its memory: restore only if you
  accept that it will refuse any checkpoint that contradicts what it signed
  after the backup. The state file is only trusted after its signatures check out.
* **The private key is `witness.key`** (mode 0600). Anyone holding it can sign
  cosignatures in your name. To retire a key, create a new witness and tell
  verifiers to replace the key; old proofs stay verifiable with the old key.
* **Clock.** The witness stamps cosignatures with its system clock. Run NTP
  (or better, an authenticated time source), because verifiers will read your
  timestamp as the time you saw the checkpoint.
* **A refusal is a signal.** A `409` in the witness log with "split view" or "not
  an extension" means the log presented something inconsistent. Keep the request
  and tell the other witnesses and the log's users.

## Using witnesses from a log

```sh
forelock log serve --witness http://w1.example:8081 --witness http://w2.example:8081 \
                   --witness http://w3.example:8081 [--witness-interval 5s]
curl http://127.0.0.1:8080/v1/witnesses        # per-witness state and last error
```

and from the client:

```sh
forelock anchor contract.txt --server https://log.example --pubkey log.pub \
                --wait-witnesses --min-witnesses 2 [--witness-timeout 30s]
forelock verify contract.txt contract.txt.qproof --pubkey log.pub \
                --witness-key w1.pub --witness-key w2.pub --witness-key w3.pub --quorum 2
```

If the witnesses do not answer in time, `anchor --wait-witnesses` still writes the
(valid, unwitnessed) proof, because the entry is already in the log, and then
exits with an error so scripts notice. You can run it again later; the entry is
simply anchored once more.

`forelock verify` without `--quorum` prints `NOT WITNESSED: witnesses not
required`, and with `--quorum K` fails unless K distinct trusted witnesses
cosigned. `--witness-key` and `--quorum` must be given together.

## External anchoring

Witnesses are one way to stop the operator rewriting history. Another is to
publish checkpoints somewhere the operator cannot edit. See
[external-anchoring.md](external-anchoring.md).

## Dual-signed logs

A log can sign its checkpoints with both ML-DSA-65 and SLH-DSA-SHAKE-128s
([proof-format.md](proof-format.md) section 14). Witnesses work with such a log
unchanged: a witness follows the log's **ML-DSA** key, verifies the ML-DSA
signature of each checkpoint it is shown (over the dual bytes, which name both
keys) and cosigns the same `(origin, tree_size, root_hash, witness timestamp)` as
before. It does not check the SLH-DSA signature, so witnesses need no new key and
no new configuration, and a log that is upgraded to dual signing in mid-life keeps
its witnesses (the first dual checkpoint is at the tree head the witness already
holds, which it answers with its stored cosignature). A version 3 proof can carry
cosignatures like a version 2 proof, and `--quorum` works the same.

Witness cosignatures themselves are still ML-DSA-65 only; making witnesses
dual-sign is future work. What a witness attests (the tree head, and when it saw
it) does not depend on the log's choice of signature schemes.
