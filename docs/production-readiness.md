# Production readiness

Forelock is **not ready for production use**. It is an unaudited release
candidate. This page lists what is missing, why it matters and what would close
each gap. See also the [threat model](threat-model.md).

| Missing | Why it matters | What would close it |
|---|---|---|
| Internal review only | An AI-assisted adversarial pass over the verifier found no way to make `verify` accept forged bytes, and one protocol gap: cosignatures do not cover the checkpoint timestamp or key ([threat model](threat-model.md), [draft fix](design/cosignature-v2.md)). That was not an independent review | The audit below |
| Independent security and cryptography audit | Nobody outside the project has checked the formats, the verifier or the signing code. Parts were written with an AI assistant. | A review of [proof-format.md](proof-format.md), the verifier and the signing code by an independent reviewer, with findings fixed |
| Key rotation and revocation | A leaked or lost key has no recovery path other than publishing a new one | A protocol; see the [draft design](design/key-rotation.md) |
| Separate custody of the two log keys | `log.key` and `slh.key` sit in one folder, so one stolen copy yields both | A way to hold the keys apart, or in hardware |
| Public log and independent witnesses | Without witnesses the log operator is a single point of trust and can backdate | Witnesses run by other people, with different keys and infrastructure |
| Witness discovery | A verifier has to find witnesses and obtain their keys by hand; [witnesses.md](witnesses.md) describes a manual convention, nothing trusted or automatic | A documented, trusted way to list witnesses and their keys |
| Server TLS | The servers speak plain HTTP, so tokens travel in the clear without a proxy. [self-host.md](self-host.md) has Caddy and nginx examples, both untested | A proxy setup that someone has run, written up with the commands |
| Runs on macOS and ARM | CI builds, tests and runs the code on macOS (Apple Silicon and Intel) and Linux ARM, but the released binaries themselves have not been downloaded and run there, and Windows on ARM is untested | A person running the release binaries on that hardware |
| Second signature for witnesses and the canary feed | Both rest on ML-DSA alone | Dual signing there too (a format change) |
| File permissions on Windows | Log folders are restricted to their creator and this was checked by reading the access rules back on one Windows version, but nobody has yet tried to open a key from a second local account. Witness and canary key folders are not restricted | A test from a second account, and the same for witness and canary key folders |
| Real-world use | No known users, and one OpenTimestamps round trip checked against a public block explorer | Time, users and bug reports |

## If a time claim matters

Do not rely on the log's own clock. A single operator can write any timestamp
into a checkpoint. Use both:

* a quorum of witnesses you trust that are independent of the operator
  (`forelock verify --witness-key ... --quorum K`), and
* a completed OpenTimestamps attestation, checked against block data you trust
  (`forelock ots verify`).

This narrows the gap and does not turn the software into audited or legally
admissible evidence.
