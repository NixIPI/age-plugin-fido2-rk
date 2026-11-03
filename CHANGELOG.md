<!-- SPDX-License-Identifier: MIT
  -- Copyright (C) 2026 Jaxxen
  -->

# Changelog

All notable changes to this implementation are recorded here. The format
follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions
follow [Semantic Versioning](https://semver.org/). Each release names the
specification revision it conforms to.

## Unreleased

### Added

- `generate`, `recipients` (with `--expect`), `identity`, `pinned-identities`,
  `list`, `delete` and `devices`, and plugin mode for age, rage and sops.
- The `mlkem1024p384`, `mlkem768x25519`, X25519 and symmetric credential
  kinds, native recipients, and the empty, native opt-in and pinned identities.
- A CTAP2 client over hidraw: CTAPHID with cancellation, PIN/UV auth protocol
  2, `hmac-secret`, `hmac-secret-mc`, `credProtect`, credential management and
  touch-selection. A makeCredential or getAssertion consumes its token, as
  CTAP 2.1 requires, so each later request that needs one obtains it afresh.
- Attestation against Yubico's embedded roots, or roots passed with
  `--attestation-roots`; relay detection at `generate` and at symmetric
  encryption.
- Secret buffers in `memfd_secret`, `runtime/secret`, a Landlock sandbox, no
  core dumps, and parent-death handling.
