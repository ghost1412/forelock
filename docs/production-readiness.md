# Production readiness

Forelock is **not ready for production use**. It is an unaudited release
candidate. This page lists what is missing, why it matters and what would close
each gap. See also the [threat model](threat-model.md).

| Missing | Why it matters | What would close it |
|---|---|---|
| Independent security and cryptography audit | Nobody outside the project has checked the formats, the verifier or the signing code. Parts were written with an AI assistant. | A review of [proof-format.md](proof-format.md), the verifier and the signing code by an independent reviewer, with findings fixed |
| Key rotation and revocation | A leaked or lost key has no recovery path other than publishing a new one | A protocol; see the [draft design](design/key-rotation.md) |
| Separate custody of the two log keys | `log.key` and `slh.key` sit in one folder, so one stolen copy yields both | A way to hold the keys apart, or in hardware |
| Lock on the log folder | Two processes writing one log folder is unsafe | An exclusive file lock when a log is opened for writing |
| Public log and independent witnesses | Without witnesses the log operator is a single point of trust and can backdate | Witnesses run by other people, with different keys and infrastructure |
| Witness discovery | A verifier has to find witnesses and obtain their keys by hand | A documented, trusted way to list witnesses and their keys |
| Authentication and rate limits on the servers | Anyone who can reach a log server can append to it | Built-in controls, or a documented reverse proxy setup |
| Runs on macOS and ARM | Those release binaries are built but have not been run | A smoke test of each on real hardware or in CI |
| Second signature for witnesses and the canary feed | Both rest on ML-DSA alone | Dual signing there too (a format change) |
| File permissions on Windows | Windows does not enforce the mode bits that protect key files | Setting folder access rules, or a documented requirement |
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
