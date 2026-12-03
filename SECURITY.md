# Security policy

Forelock is early, unaudited research software. Do not rely on it as your only
evidence in a legal or safety-critical setting. See
[docs/threat-model.md](docs/threat-model.md) for what it does and does not prove.

## Reporting a vulnerability

Please report security problems privately, not in a public issue. Use GitHub's
private reporting: open the **Security** tab of this repository and choose
**Report a vulnerability**.

Useful reports include:

* a way to make `forelock verify` accept a proof for data that was never
  anchored, or for modified data;
* a way to make a witness cosign an inconsistent checkpoint;
* flaws in the proof, checkpoint, cosignature or canary feed formats;
* parser crashes or resource exhaustion from malformed `.qproof`, `.ots` or
  feed files;
* mistakes in the documented trust model.

Please include the version (`forelock version`), the commands you ran, and the
files involved. We will acknowledge a report as soon as we can and credit
reporters who want credit.

## Scope

In scope: the code in this repository and the formats it defines. Out of scope:
vulnerabilities in third-party services (OpenTimestamps calendars, Bitcoin, GitHub)
and in the underlying algorithms themselves, which should go to their authors.

Forelock never contains code that attacks or breaks cryptographic schemes, and
reports should not include any.
