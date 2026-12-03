# The canary

The canary is a **signed public status feed** about whether RSA and
elliptic-curve cryptography are still considered safe. It answers one question,
"is anything in the public record telling us to hurry?", in one word:
`GREEN`, `WATCH`, `ALERT`, or `UNREVIEWED` while the signals are drafts.

It is **observational only**. It does not test, attack, factor or measure
anything. Every signal is a short statement written and reviewed by project
maintainers, with links to the public sources it rests on (standards bodies,
published records, research venues). Nothing is fetched automatically, and
nothing is inferred by code. The level is **informational, not a guarantee**: a
GREEN canary does not mean that RSA is safe, and a late alert does not mean you
were safe until it.

## Signals

`signals/signals.json` is the one input. Schema (version 1), enforced by
`forelock canary` and by a unit test over the shipped file:

```json
{
  "schema_version": 1,
  "notice": "Curated by project maintainers ... verify at source ...",
  "signals": [
    {
      "id": "rsa-factoring-records",
      "title": "Short headline",
      "category": "factoring-records",
      "status": "green",
      "summary": "A qualitative, verifiable statement.",
      "sources": ["https://example.org/authoritative-page"],
      "last_reviewed": "",
      "needs_review": true
    }
  ]
}
```

| Field | Rules |
|---|---|
| `schema_version` | must be `1` |
| `notice` | text shown with the feed (may be empty), at most 1000 bytes |
| `signals` | 1 to 64 entries; an empty list is rejected, because an empty canary must never read GREEN |
| `id` | `^[a-z0-9][a-z0-9-]{0,63}$`, unique |
| `title` | non-empty, at most 120 bytes |
| `category` | `^[a-z0-9][a-z0-9-]{0,39}$`. Used so far: `factoring-records`, `quantum-hardware`, `standards-and-guidance`, `forgery-reports` |
| `status` | `green` (nothing of concern), `watch` (developing, worth attention), `alert` (credible evidence that a scheme is weakening) |
| `summary` | non-empty, at most 2000 bytes. Keep it qualitative and checkable |
| `sources` | 1 to 8 `http(s)` URLs without whitespace, each at most 300 bytes |
| `last_reviewed` | `YYYY-MM-DD`: the date a maintainer last checked the signal against its sources. May be empty only while `needs_review` is true |
| `needs_review` | optional boolean: a maintainer has not yet confirmed this signal's wording or status at the sources |

All text must be valid UTF-8 without control characters (so a value can never
inject a line into the signed form).

### Curation policy

* Say only what you can state accurately and source. Prefer qualitative
  statements ("no public factoring of a modulus of the sizes in use") over
  specific numbers, and link to the authoritative body.
* Mark anything uncertain as "Needs maintainer review" in the summary and set
  `needs_review`. Clear the flag only after reading the source.
* A signal is **stale** if `last_reviewed` is more than 120 days before the feed
  was generated. `forelock canary status` and the dashboard flag stale signals;
  staleness does not change the level.
* Raise a status when a credible public source says so, not on rumour. An `alert`
  should always link the source that justifies it.

### Review state of the shipped signals

The 8 entries in `signals/signals.json` were first drafted from general
knowledge. On 2026-12-03 seven of them were checked against their sources with
AI assistance, corrected, and given a review date; several sources and numbers
changed as a result (for example the largest public RSA factoring record and the
status of NIST IR 8547). **This was not a human maintainer's review.** A
maintainer should spot-check each entry against its sources before the canary
is announced.

The NSA CNSA 2.0 signal is still unreviewed (`needs_review: true`, no
`last_reviewed`): its source could not be opened during the check. While any
signal is unreviewed the dashboard says so, and it can never read GREEN.

## The aggregate level

The level is a pure function of the signal statuses
(`canary.Aggregate`, unit tested):

| Condition | Level |
|---|---|
| any signal is `alert` (or has an unknown status) | `ALERT` |
| otherwise, two or more signals are `watch` | `WATCH` |
| otherwise, any signal is unreviewed (`needs_review` set, or no `last_reviewed`) | `UNREVIEWED` |
| otherwise | `GREEN` |

So a single `watch` is displayed prominently on its signal but does not move the
level; two developing items do. The rule is deliberately simple and conservative
in one direction only: a malformed status can raise the level, never lower it.
Verifiers recompute the level from the signals and reject a feed whose stated
level differs, even if the signature is valid.

## The signed feed

```sh
forelock canary status [--file signals/signals.json]     # print level and signals
forelock canary keygen [--out-dir DIR]                   # canary.key (secret) + canary.pub
forelock canary sign --key canary.key [--out feed.json]  # sign the signals into a feed
forelock canary verify feed.json --pubkey canary.pub     # verify a feed
```

`feed.json`:

```json
{
  "format": "forelock-canary-feed",
  "version": 1,
  "generated_at": "2026-12-03T15:50:18Z",
  "level": "GREEN",
  "notice": "...",
  "signals": [ { ...as in signals.json... } ],
  "signing_key": { "fingerprint": "<hex>", "public_key": "<base64, optional>" },
  "signature": "<base64, 3309 bytes decoded>"
}
```

### Feed canonical form (the signed bytes)

Lines of `name: value`, each terminated by a single `\n`, in exactly this order;
the first line is the literal tag with no `name: ` prefix:

```
forelock-canary-feed-v1
generated_at: <UTC YYYY-MM-DDTHH:MM:SSZ>
level: <GREEN|WATCH|ALERT>
notice: <notice>
signals: <number of signals>
```

followed, for each signal in feed order, by:

```
signal: <id>
title: <title>
category: <category>
status: <green|watch|alert>
last_reviewed: <YYYY-MM-DD>
needs_review: <true|false>
summary: <summary>
sources: <number of sources>
source: <url>                       (one line per source, in order)
```

The signature is ML-DSA-65 (FIPS 204, pure `ML-DSA.Sign`) with the **context
string** `forelock-canary-feed-v1` (ASCII, 23 bytes), over those bytes. The
context separates feed signatures from log checkpoints (`forelock-checkpoint-v1`)
and witness cosignatures (`forelock-cosignature-v1`), so the feed key could never
be tricked into signing something that verifies as one of those. Because the
signed form is an explicit byte string, there is no JSON canonicalization
ambiguity: reordering signals, editing any word, source, date or flag, or
changing the level or time invalidates the signature.

`signing_key.public_key` is optional and, as for proofs, a convenience only: pin
the key you obtained out of band with `--pubkey`. Without `--pubkey`,
`forelock canary verify` works against the embedded key and says loudly that it
does not prove who signed the feed. Anybody can sign a feed with a key of their own.

The feed signature is ML-DSA-65 only; SLH-DSA dual signing of checkpoints
([proof-format.md](proof-format.md) section 14) has not been extended to the
canary feed (future work).

The signing key is a normal ML-DSA-65 key (`forelock canary keygen`). Keep it
offline or in CI secrets, publish `canary.pub` and its fingerprint in the
repository README, and rotate it by publishing a new key.

## The dashboard

`web/canary/` is a static page: `index.html`, `style.css`, `app.js`. No
framework, no build step, no external requests (a Content-Security-Policy meta tag
forbids them), light and dark themes from CSS variables, responsive down to phone
width. It fetches `feed.json` from the same directory and shows:

* the overall level, large, with a symbol as well as colour, and the plain
  statement of what it means;
* every signal: status, category, summary, "needs maintainer review" and "stale"
  flags, last-reviewed date and source links;
* the signing key fingerprint and feed time;
* a "verify this feed yourself" snippet with the CLI command and a copy button;
* a visible disclaimer that the signal is informational, not a guarantee.

If the feed cannot be loaded it says **NO DATA**, never GREEN. If the level in the
feed disagrees with its own signals, it shows an error and ALERT. The page does
**not** verify the signature in the browser (there is no ML-DSA in a browser's
standard library and no dependency is added); it says so and points to the CLI.
All feed text is inserted as text, never as HTML, and only `http(s)` links are
rendered.

To preview locally:

```sh
forelock canary keygen --out-dir /tmp/canary-key
forelock canary sign --key /tmp/canary-key/canary.key --out web/canary/feed.json
cp /tmp/canary-key/canary.pub web/canary/
python3 -m http.server -d web/canary 8000      # then open http://127.0.0.1:8000
```

(Browsers refuse `fetch` from `file://`, so the page must be served. `feed.json`
in `web/canary/` is git-ignored.)

## Publishing with GitHub Pages

`.github/workflows/canary-pages.yml` runs on a push to `main` that touches
`signals/` or `web/canary/` (and on manual dispatch). It validates the signals,
then, **only if the repository secret `CANARY_SIGNING_KEY` is set**, builds
`forelock`, signs `signals/signals.json` into `feed.json`, publishes `canary.pub`,
verifies the feed against that key, and deploys `web/canary/` plus the feed to
GitHub Pages using only the official `actions/*` actions. With the secret absent
it prints a notice and deploys nothing. Pull requests only validate the signals.

Setup, once:

1. `forelock canary keygen --out-dir ./canary-key`
2. Store the contents of `canary-key/canary.key` as the repository secret
   `CANARY_SIGNING_KEY`, publish `canary.pub` and the fingerprint in the README,
   and delete the local copy of the private key (or keep it offline).
3. Enable GitHub Pages with source "GitHub Actions".

No private key is, or ever should be, committed to the repository. The workflow
has not been run (it can only run on GitHub).

## Future research: a tripwire key (not implemented)

**This section describes an idea. Nothing here exists in the code, and nothing in
this project attacks or breaks any scheme.**

The canary above reports what humans have read. A "tripwire" would instead give
an *automatic* signal, by committing in public to a **bounty key**: a classical
RSA or ECC key pair generated in public, whose private half is destroyed and which
is used to sign one fixed statement and to guard a small, openly published reward,
for example a coin balance or a signed challenge message. If anyone ever produces a
valid signature under that key that the original holder could not have made, the
tripwire has fired, because the only way to do so would be to break the scheme
that protects it. Because the check is just "does this public signature verify",
it requires no attack code in this project: observers would only watch for a new
valid signature on the public key.

Open research questions, which is why it is not built:

* Making credible that the private key was destroyed (ceremony, multiple
  independent witnesses of key generation) and that nobody kept a copy. A
  tripwire that fires because the key leaked is a false alarm that destroys trust
  in the canary.
* Choosing key sizes and curves so that the tripwire fires *before* the keys in real
  use fall (a weaker key) without firing so early that it is meaningless.
* The reward and its custody: what is at stake, who holds the funds, and what
  makes claiming it a public, unambiguous event rather than a private sale.
* Legal and ethical considerations of publishing a bounty on a key.
* Quantum-specific issues: a key that is only broken by a quantum computer may be
  broken *quietly* by an adversary who does not claim the prize.
* How the tripwire feeds the canary without letting a single false report move
  the level (it would be one more signal, with a status set by humans).

Until that research is done, the canary stays a human-curated list.
