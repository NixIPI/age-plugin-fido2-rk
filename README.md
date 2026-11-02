<!-- SPDX-License-Identifier: MIT
  -- Copyright (C) 2026 Jaxxen
  -->

# age-plugin-fido2-rk

An [age](https://age-encryption.org) plugin whose keys live on a FIDO2 security
key as **resident credentials**, so decrypting needs **no identity file**:

```
age -d -j fido2-rk secrets.age
```

- **No identity file.** The key lists its own credentials.
- **No key needed to encrypt.** Recipients are public keys, post-quantum
  (ML-KEM-1024 with P-384) by default; an opt-in symmetric mode keeps a fresh
  secret per file instead.
- **Recipients rederivable from the key alone**, with attestation checked at
  creation and matchable later against the recipients you already use.
- **One device, one entry.** No `FIDO2_TOKEN` juggling when your YubiKey also
  exposes a smart-card interface.
- **Ctrl+C releases the key immediately.**
- **Nothing written to disk** unless you ask, and never a secret.
- Works with **age**, **rage** and **sops**.

## Status

**Pre-implementation.** This is the Go implementation of age-plugin-fido2-rk's
book, in the [NixIPI spec](https://gitlab.com/nixipi/nixipi-spec) at
[`books/age-plugin-fido2-rk/`](https://gitlab.com/nixipi/nixipi-spec/-/tree/main/books/age-plugin-fido2-rk).
It pins the spec as a flake input and must pass its conformance suite. The
book is written; this implementation is a skeleton.

```
nix run .#book      # read the book at the pinned revision of the NixIPI spec
nix build           # build the plugin
nix develop         # Go and every tool the book names
./ci.sh             # every job the pipeline defines
```

## Security

See [`SECURITY.md`](SECURITY.md). Please do not report vulnerabilities in public
issues or on the GitHub mirror when it exists.

## Contributing

The canonical repository is
[gitlab.com/nixipi/age-plugin-fido2-rk](https://gitlab.com/nixipi/age-plugin-fido2-rk).
Behavior changes start in the book, in the NixIPI spec.

## License

MIT. See [`LICENSE`](LICENSE).
