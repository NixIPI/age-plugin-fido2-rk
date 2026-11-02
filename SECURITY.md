<!-- SPDX-License-Identifier: MIT
  -- Copyright (C) 2026 Jaxxen
  -->

# Security

The disclosure policy for age-plugin-fido2-rk is part of its book, in the NixIPI
spec:
[`books/age-plugin-fido2-rk/SECURITY.md`](https://gitlab.com/nixipi/nixipi-spec/-/blob/main/books/age-plugin-fido2-rk/SECURITY.md).
It says what counts as a flaw, how to report one, and how a report is handled.

Reports are encrypted to this key. Take the key itself from the policy in the
live repository, and verify its fingerprint before encrypting:

| | |
|---|---|
| Identity | `Jaxxen <gpg@jaxxen.dev>` |
| Primary key | `ed25519/D8710AD2EA39E1B3` — sign, certify |
| Fingerprint | `C399 8157 5038 63E7 D99C  5ECA D871 0AD2 EA39 E1B3` |
| Encryption subkey | `cv25519/3A21F40FF3B384B8` |
| Subkey fingerprint | `6D72 1973 A40B EE90 9521  9069 3A21 F40F F3B3 84B8` |

Please do not report vulnerabilities in public issues or on the GitHub mirror
when it exists.
