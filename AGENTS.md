<!-- SPDX-License-Identifier: MIT
  -- Copyright (C) 2026 Jaxxen
  -->

# AGENTS.md

Rules for any agent working in this repository, assuming no prior context. Read
this file completely before taking any action.

## What this repository is

The Go implementation of `age-plugin-fido2-rk`, an age plugin whose keys live on
a FIDO2 security key as resident credentials, so decryption needs no identity
file (`age -d -j fido2-rk`).

## Before you change anything

**A session that starts without context reads first and changes nothing.** Read
this file, `PLAN.md`, and the parts of the book the work touches. Then tell the
user what you understand and what the book does not answer, and wait for an
explicit OK. Until then, the working tree is not yours to edit.

**Ask before touching a security key or any other device**, even to read it.

## The specification

**This project is specification-first. The book is the source, and this
repository is compiled from it.** The book is in the NixIPI spec,
`gitlab.com/nixipi/nixipi-spec`, at `books/age-plugin-fido2-rk/`, with its
conformance suite in `conformance/age-plugin-fido2-rk/`. Writing the book,
quoting a decision and allocating an identifier follow that repository's
`AGENTS.md`, and happen there, never here.

An implementation must be derivable from the book alone. A fact needed to write
code that the book does not hold is a specification gap: raise it with the user
and write it into the book, never fill it silently here. A behavior change lands
in the NixIPI spec before the commit that implements it here, and a release is
only tagged from a revision that passes the conformance suite of the
specification release it pins.

`flake.lock` pins the NixIPI spec. `nix flake check` builds the book at that
revision, and `nix run .#book` serves it. Move the pin with `nix flake update
nixipi-spec` once the spec change the code needs is pushed. In the dev shell,
`$NIXIPI_SPEC` is the pinned spec.

Spec tooling shares no code with this implementation.

`PLAN.md` carries build order and what is still to come, and is expected to go
stale.

## Code

- Go 1.26, module `gitlab.com/nixipi/age-plugin-fido2-rk`, laid out as the
  book's Repository layout chapter says. The dev shell sets `GOTOOLCHAIN=local`
  and `GOEXPERIMENT=runtimesecret`, and pins every tool through `flake.lock`.
- `vendor/` is committed, and the Nix package uses `vendorHash = null`. After
  changing dependencies, run `go mod tidy` and `go mod vendor`.
- Comments are minimal: the book is the documentation.
- Tests never touch a real key. They run the NixIPI spec's
  `age-plugin-fido2-rk-mock`, a software authenticator following CTAP 2.1,
  from the dev shell at the pinned spec (or `AGE_FIDO2_RK_MOCK_BIN`), through
  `internal/ctap/mockkey`; they skip without it. The end-to-end tests in
  `cmd/age-plugin-fido2-rk` build a `testseam` binary and drive it, with the
  dev shell's age and rage, through `AGE_FIDO2_RK_MOCK`; they skip without age
  on `PATH`. `checks.conformance` runs the spec's harness against the release
  and test builds. Hardware runs are the user's, by hand.
- `./ci.sh` passes before any commit is proposed.

## Commits

**Never commit, push, tag, or open a merge request without an explicit OK from
the user. Never infer permission from context, from a plan, or from a prior
OK.**

**Never run `git commit` at all; the user runs it.** Commits and tags are signed
with the user's own keys, so anything you create is unsigned. The same holds for
anything that creates or rewrites a signed object: `git commit --amend`,
`git tag -s`, `git rebase`, `git cherry-pick`, `git merge`.

Propose a commit in a `txt` block the user can paste:

```txt
scope[(sub[, sub]...)][, scope...][!]: imperative lowercase summary

<description>

Co-authored-by: Claude <noreply@anthropic.com>
```

Scopes: a package, `cmd`, `ctap`, `rk`, `attest`, `secmem` or `sandbox`, with
its subpackage as a sub-scope (`ctap(mockkey)`); `flake`, `ci`, `git` and
`vendor`; the root documents as `docs(agents, changelog, plan, readme,
security)`; `all` for a commit that touches the whole repository. A scope
appears at most once in each form. `!` before the colon marks a breaking change.

AI-assisted commits end with exactly one trailer, and no session links.

## Licensing

MIT, `Copyright (C) 2026 Jaxxen`. Every file starts with an SPDX block in its
language's comment syntax, followed by one blank line; a shebang, or a Go
`//go:build` line, which gofmt keeps first, stays on line 1 with the block
after it. `REUSE.toml` annotates files with no comment syntax,
and `reuse lint` checks the whole tree. Confirm with the user before adding or
changing any SPDX block or annotation.

No AAGUID, and nothing that cannot be licensed, enters the repository: no data
from FIDO's Metadata Service, and no object captured from a real key, whose
authenticator data and certificate carry its AAGUID. Yubico's public CA
certificates are the one outside content, licensed to Yubico alone under
`LicenseRef-Yubico-Public-Certificates`. `.gitleaks.toml` fails `sast:secrets`
on any UUID and on any 32-digit hex string after the word `aaguid`.

## Hosting

`gitlab.com/nixipi/age-plugin-fido2-rk` is canonical. Its read-only GitHub
mirror, `github.com/nixipi/age-plugin-fido2-rk`, does not exist yet. Every
hosting step is outward-facing and is confirmed with the user first.
