# Contributing to Forelock

Thank you for looking. Forelock is early, unaudited research software, so
careful review is the most valuable contribution.

## Where help is most useful

* **Protocol review** of [docs/proof-format.md](docs/proof-format.md) and
  [docs/threat-model.md](docs/threat-model.md): ambiguities, missing checks,
  anything a verifier could be tricked into accepting.
* **Running a witness** (see [docs/witnesses.md](docs/witnesses.md)). Independent
  operators are what close the single-log-operator gap.
* **Bug reports** that make `forelock verify` accept something it should not, or
  reject something it should accept.
* **Canary signal corrections**: a statement that is wrong, out of date, or
  missing a better primary source (use the "Canary signal correction" template).
* Adapters, docs and tests. Look for issues labeled `good first issue`.

Security problems go through private reporting, not public issues. See
[SECURITY.md](SECURITY.md).

## Ground rules

* **No cryptography of our own.** Forelock composes standard primitives (ML-DSA,
  SLH-DSA, SHA-256, SHA3-256) from a single vetted library. Changes that add a
  new algorithm, a new dependency, or change a signed byte format need a design
  discussion in an issue first.
* **Nothing that attacks or breaks a cryptographic scheme.** Forelock is
  defensive. Such code will not be accepted.
* **Keep verification strict.** Parsers reject unknown fields and malformed
  input; do not loosen that to make a case pass.
* **Be honest in docs and output.** Never claim an audit, legal weight, or
  authorship proof. Say what is verified and what is not.

## Development

You need Go 1.25 or later.

```sh
gofmt -l .                 # must print nothing
go vet ./...
go test ./...              # all tests, including the slow dual-signing ones
go test -race ./...        # skips the slowest dual-signing tests; run both
```

CI runs the same checks on Linux, and vet and the plain tests on Windows. The
bash demos in `examples/` run on Linux in CI.

Please add a test for every change, including a tamper or negative case when you
touch verification. Parsers have fuzz targets; a short fuzz run on anything you
change is welcome:

```sh
go test ./pkg/proof -run '^$' -fuzz '^FuzzParse$' -fuzztime 40s -fuzzminimizetime 1x
```

Keep `-fuzzminimizetime 1x` for short runs. Some seeds are tens of kilobytes, and
with the default setting Go can spend the whole run shrinking them instead of
testing new inputs.

## Commits and pull requests

Keep commits focused, with a message that says what changed and why. Describe
in the pull request what you ran and what you could not check.
