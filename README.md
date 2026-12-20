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

**Pre-release.** This is the Go implementation of age-plugin-fido2-rk's book,
in the [NixIPI spec](https://github.com/nixipi/nixipi-spec) at
[`books/age-plugin-fido2-rk/`](https://github.com/nixipi/nixipi-spec/tree/main/books/age-plugin-fido2-rk).
It pins the spec as a flake input and must pass its conformance suite before it
is released. Until the first specification release, the format may change, and
nothing encrypted with this build is promised to decrypt with a later one.

Linux x86_64 is tested. Linux aarch64 is built and untested. Windows and macOS
are not supported in v1, and a Linux kernel running under WSL counts as Windows,
so the plugin refuses to use a key there. Other Linux VMs on Windows hosts
cannot be detected; their memory is readable by the host, so treat them the
same way.

## Install

With Nix, add the flake to your inputs and install it next to age and sops:

```nix
inputs.age-plugin-fido2-rk.url = "github:nixipi/age-plugin-fido2-rk";
inputs.age-plugin-fido2-rk.inputs.nixpkgs.follows = "nixpkgs";
```

```nix
environment.systemPackages = [
  pkgs.age
  pkgs.sops
  inputs.age-plugin-fido2-rk.packages.${pkgs.system}.default
];
```

`overlays.default` adds `pkgs.age-plugin-fido2-rk`. For one-off use:

```
nix shell github:nixipi/age-plugin-fido2-rk nixpkgs#age -c age -d -j fido2-rk FILE
```

Without Nix, Go 1.26 or later is enough:

```
GOEXPERIMENT=runtimesecret go install github.com/nixipi/age-plugin-fido2-rk/cmd/age-plugin-fido2-rk@VERSION
```

A build without `GOEXPERIMENT=runtimesecret` works, but gives up `runtime/secret`'s
erasure of secrets copied onto the Go heap, and says so on every run.

Release binaries come with a `SHA256SUMS` file signed with the author's SSH
signing key. Verify both before use:

```
ssh-keygen -Y verify -f allowed_signers -I SIGNER -n file -s SHA256SUMS.sig < SHA256SUMS
sha256sum -c SHA256SUMS
```

Builds are reproducible: `nix build github:nixipi/age-plugin-fido2-rk/TAG` and
`sha256sum result/bin/age-plugin-fido2-rk` reproduce a release binary's hash.

On systemd distributions, including NixOS, the logged-in user can already reach
FIDO devices; the plugin ships no udev rules.

## Use

```
age-plugin-fido2-rk generate --name laptop
age -r age1fido2-rk1… -o notes.age notes.txt
age -d -j fido2-rk notes.age
```

`generate` creates a resident credential on the key and prints its recipient.
Encrypting needs no key. Decrypting needs no identity file: the key lists its
own credentials. `recipients` rederives every recipient from the key alone, and
`recipients --expect` checks them against the ones you already use, such as
those in your `.sops.yaml`.

age 1.3 or later and rage 0.11 or later are tested. Encrypting to a native
post-quantum recipient (`--native`, `age1pq1…`) needs age 1.3 or later.
Encrypting to a symmetric recipient needs a client that passes plugin prompts
through while encrypting: age 1.3.2 and rage 0.11.4 do.

**alwaysUv.** A `--no-uv` credential's secret is the one the key returns
without user verification. If you later turn on the key's `alwaysUv` option,
that credential can never produce its secret on that key again, and files
encrypted only to it are lost. `generate` refuses `--no-uv` while `alwaysUv` is
on.

**Back up.** A security key is the only copy of its credentials. Encrypt to a
second key, or to an offline `age1pq1…` recipient, as well.

## sops

```
export SOPS_AGE_KEY=AGE-PLUGIN-FIDO2-RK-1PE25CT
```

The identity is a constant, not a secret, so it can live in a shell profile.
With other identities in the same variable, list native age keys first, so that
files they open never reach the plugin's prompts.

- **sops shows none of the plugin's messages.** The PIN prompt is what names
  the touch; a touch-only credential's request shows only as the key blinking.
- **sops starts one plugin process per encrypted blob**, and stanzas do not say
  which credential they are for, so a blob for another `fido2-rk` credential
  costs a prompt and a touch before it is rejected. List your everyday key's
  recipient first in `.sops.yaml`. With only the backup key plugged in, a
  decryption prompts twice.
- **sops wraps the data key separately for each recipient**, so a post-quantum
  recipient next to classic ones, such as host keys converted with
  `ssh-to-age`, protects a file only as well as the weakest of them, unless the
  hosts also use `age1pq1…` keys.
- **Encrypting needs the plugin on `PATH`** wherever sops wraps a data key:
  `sops encrypt`, `sops updatekeys`, and `sops edit` creating a new file.
  Native recipients remove that need for others.
- **A symmetric recipient** works only for people who hold its key: `sops
  encrypt`, every `sops updatekeys`, and `sops edit` creating a new file ask for
  a touch and, for a UV credential, user verification. Saving an existing file
  does not, because sops keeps its data key. Nobody else, a colleague or CI,
  can encrypt to it.
- **sops-nix decryption at activation is out of scope**: nobody is at a terminal
  to type a PIN. Use a host age key for secrets that must decrypt unattended,
  with the plugin's recipient as the administrator's copy.
- **Attestation protects against a rogue device, not an edited `.sops.yaml`.**
  Whoever can edit that file can replace a recipient outright. Protect `main`,
  review pull requests and sign commits.

## Environment

| Variable | Default | Effect |
|---|---|---|
| `FIDO2_TOKEN` | unset | use this hidraw path and no other device |
| `AGE_FIDO2_RK_UV` | `auto` | user verification: `auto`, `pin` or `builtin` |
| `AGE_FIDO2_RK_TIMEOUT` | `30s` | bound on every wait for the key: `<n>s`, `<n>m`, or a bare number of seconds |
| `AGE_FIDO2_RK_DEBUG` | unset | `1` writes a debug log to standard error |
| `AGE_FIDO2_RK_MLOCKALL` | unset | `1` requests `mlockall`, where `RLIMIT_MEMLOCK` allows it |

## Hardening your system

The plugin keeps its own secrets off disk. age, sops and your editor hold the
same secrets and the plaintext, and the plugin cannot protect them. On NixOS:

```nix
{
  swapDevices = [{
    device = "/dev/disk/by-partuuid/…";
    randomEncryption.enable = true;
  }];
  systemd.coredump.settings.Coredump.Storage = "none";
  boot.tmp.useTmpfs = true;
}
```

If you hibernate, put swap inside LUKS instead, or use `zramSwap.enable = true`
alone. `sops edit` writes the plaintext to `$TMPDIR` for your editor, so also
turn off your editor's swap, undo and backup files for secrets; in Vim:

```vim
autocmd BufRead,BufNewFile */secrets/* setlocal noswapfile noundofile nobackup nowritebackup
```

These are recommendations; the plugin never changes your system configuration.

## Development

```
nix run .#book      # read the book at the pinned revision of the NixIPI spec
nix build           # build the plugin
nix develop         # Go and every tool the book names
./ci.sh             # every job the pipeline defines
```

## Security

See [`SECURITY.md`](SECURITY.md). Please do not report vulnerabilities in public
issues.

## Contributing

The canonical repository is
[github.com/nixipi/age-plugin-fido2-rk](https://github.com/nixipi/age-plugin-fido2-rk).
Behavior changes start in the book, in the NixIPI spec.

This repository moved from GitLab to GitHub. CI is pending migration; when it migrates, this line and `.gitlab-ci.yml` will be removed.

## License

MIT. See [`LICENSE`](LICENSE).
