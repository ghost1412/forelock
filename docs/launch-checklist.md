# Launch checklist

A practical list for announcing Forelock on Hacker News, Reddit and a blog.
**Everything below is a draft. Nothing has been posted anywhere**, and nothing in
this repository posts on your behalf. Placeholders are written in `<angle
brackets>`.

## 0. Do not launch until these are true

- [ ] The seed signals in `signals/signals.json` have been checked against their
      sources by a maintainer, corrected, and `needs_review` cleared where
      confirmed. Every link opens. (They were drafted without being able to open the
      URLs.) See [canary.md](canary.md#the-shipped-seed-data-needs-review).
- [ ] `gofmt -l .` prints nothing, `go vet ./...` and `go test -race ./...` pass on
      the commit you are announcing, and CI is green on `main`.
- [ ] The GitHub-only pieces have been run once for real, on a test repository or a
      pre-release branch: the Action (`action.yml`), `release.yml` on a throw-away
      tag, and `canary-pages.yml` with `CANARY_SIGNING_KEY` set. None of them could be
      run outside GitHub when they were written.
- [ ] A release exists with binaries for linux, darwin and windows (amd64, arm64)
      and `SHA256SUMS`. The README's install instructions work from a clean machine.
- [ ] The Pages site loads, shows the right level, and `forelock canary verify`
      passes against the published `feed.json` and `canary.pub`.
- [ ] The canary public key fingerprint is published in the README and the
      repository description, so people can pin it without trusting the site.
- [ ] A public reference log and at least two independent witnesses are running,
      or the README says plainly that you are not running one and shows how to
      run your own. Do not link a demo log that may disappear.
- [ ] The README and threat model say what the project does **not** do:
      unaudited, not legal advice, not a proof of authorship, witnesses must be
      independent to mean anything.
- [ ] You have read the module path placeholder note in the README
      (`github.com/ghost1412/forelock`) and decided whether to rename it first;
      changing it after launch breaks importers.
- [ ] A security contact exists (an email alias or GitHub private vulnerability
      reporting is enabled), because launches attract reports.
- [ ] Issues are enabled, with 3 to 5 `good first issue` items (new artifact
      adapters such as PDF signatures, container images; a second feed
      `Anchorer`; a browser-side ML-DSA verifier).

## 1. Message discipline

Say, plainly:

* the problem: signatures made today with RSA/ECDSA can be forged after a break, so
  old evidence loses its value unless something dates it with primitives that do
  not break;
* what Forelock is: hash-anchoring plus post-quantum signed Merkle checkpoints,
  verifiable offline, with independent witnesses so the log operator is not the
  only party you trust;
* what it is not: not a quantum computer detector, not an attack tool, not a
  legal opinion, not audited;
* that the date of Q-Day is uncertain and the canary is informational.

Avoid: fear, countdowns, "RSA is already broken", any claim about when or whether a
quantum computer will exist, and any number you have not sourced.

## 2. Hacker News

- [ ] Post as a link to the repository (or to the blog post), not as a text post
      with a pitch.
- [ ] Title is plain and factual, no superlatives, no emoji, under about 80
      characters. Drafts:
  - `Show HN: Forelock – Prove your signatures existed before Q-Day (post-quantum, offline-verifiable)`
  - `Show HN: Forelock – Anchor files, signatures and git commits in a witnessed post-quantum log`
  - `Show HN: A transparency log for dating signatures with post-quantum evidence`
- [ ] First comment from you, posted immediately, explaining: what it does, the
      30-second demo (paste the commands), the threat model in three sentences,
      what is unfinished, and what feedback you want (protocol review, witness
      operators). Draft:

  > I built this because signatures made with RSA/ECDSA today lose their evidentiary
  > value if those schemes are ever broken: an old signature can't be told from a
  > forgery. Forelock hashes a file, detached signature or git commit locally
  > (SHA-256 and SHA3-256), puts only the digests in an RFC 6962 Merkle log whose
  > checkpoints are signed with ML-DSA-65, and gives you a self-contained proof you
  > verify offline. Independent witnesses cosign checkpoints so you don't have to
  > trust the log operator alone for the date. There's also a canary page that
  > summarizes public signals about RSA/ECC safety (human-curated, informational).
  > It is unaudited, the protocol is documented in docs/proof-format.md, and the
  > threat model (including what witnesses do not fix) is in docs/threat-model.md.
  > I'd especially like review of the witness protocol and people willing to run a
  > witness. `<repo URL>`

- [ ] Be online for the first 3 to 4 hours to answer. Answer technical criticism
      with the threat model, concede real gaps, and open issues for them.
- [ ] Do not ask for upvotes, do not share the link in "please upvote" channels,
      and do not post from multiple accounts.

## 3. Reddit

Read each subreddit's rules first; many restrict self-promotion and require
disclosure that you are the author. Do not cross-post identical text everywhere on
the same day.

- [ ] r/crypto: protocol-focused, expects precision and humility. Lead with the
      formats and the witness protocol, link the spec, say it is unaudited.
- [ ] r/netsec: lead with the practical use (anchoring releases and signed commits
      in CI), link the GitHub Action.
- [ ] r/golang: lead with the library layout and the dependency footprint (one
      cryptographic dependency).
- [ ] Always: disclose that you are the author, state it is unaudited, no
      marketing language. Draft title: `I built an open-source toolkit to date
      signatures with post-quantum evidence before RSA/ECC ever break (looking for
      protocol review)`.
- [ ] Do not ask for votes. Reply to every substantive comment.

## 4. Blog post

Working title: **What happens to old signatures after Q-Day?** (alternative: *Dating
your signatures with evidence that survives a break of RSA*). Draft outline:

1. **The hook (150 words).** A contract signed in 2026 with RSA. In some future,
   anyone can produce a signature that looks exactly the same. What is the 2026
   signature worth then?
2. **Two different problems.** New data can use post-quantum signatures. Old
   data, already signed, cannot be re-signed by people who are gone or keys that
   are lost. Only evidence that the signature *existed earlier* helps.
3. **Why timestamps from classic authorities are not enough.** RFC 3161 timestamp
   tokens are signed with RSA/ECDSA; after a break they are forgeable too. What
   survives: hash functions and post-quantum signatures.
4. **How Forelock works.** Dual hashing; the Merkle log; ML-DSA-65 checkpoints;
   the proof bundle; offline verification. Include the 30-second demo.
5. **The honest weakness: the operator.** Backdating and split views, shown with a
   short demonstration if you like. Then witnesses: how a cosignature works, what
   the quorum means, and what independent has to mean.
6. **What it does not prove.** Authorship, validity of the signature, legal weight.
   Link the threat model.
7. **Use it in CI.** Anchor release artifacts and signed commits with the GitHub
   Action; show the workflow.
8. **The canary.** What it is (curated, informational), what it is not, how to
   verify the feed, and why the human curation is the point.
9. **Status and ask.** Unaudited, what is done and what is next (claim, breaker,
   more anchors); a call for witness operators, protocol reviewers and contributors.
10. **Appendix.** Spec links, the exact commands, and the checksum/fingerprint of
    the release and the canary key.

Before publishing: have a cryptographer who is not the author read sections 4 to 6;
run every command in the post on a clean machine; remove any statement you cannot
source.

## 5. Launch week

- [ ] Day 1: publish the blog post and the repository release; post Show HN the
      same morning (a weekday, US morning is typical); then r/netsec and r/crypto
      later in the week, not the same hour.
- [ ] Day 1 to 3: answer comments and issues within hours; fix any broken command
      in the README immediately and say so.
- [ ] Day 3: summarise the feedback into issues and a short "what we learned"
      update; credit reviewers.
- [ ] Week 2: ask the people who offered to run witnesses for their keys and
      publish the list (with fingerprints) in the README.
- [ ] Keep a note of what you promised in public (response times, fixes, review)
      and keep those promises.

## 6. After the launch

- [ ] Watch `GET /v1/witnesses` of the public log and the witnesses' own logs for
      refusals; a `409` is a signal worth investigating.
- [ ] Review canary signals on a schedule (at least every 120 days: older ones are
      shown as stale) and record the review date.
- [ ] Do not start Phase 3 until the first real users have used Phase 2 for real
      work.
