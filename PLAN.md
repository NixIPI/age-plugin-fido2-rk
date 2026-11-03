<!-- SPDX-License-Identifier: MIT
  -- Copyright (C) 2026 Jaxxen
  -->

# PLAN

Build order and what is still to come. Project management, expected to go
stale; the book, in the NixIPI spec, is the specification. The book's own work
(provenance rounds, the open questions and the conformance suite) is tracked in
the NixIPI spec's `PLAN.md`.

**If this plan needs something the book does not already imply, that is a
specification gap.** Record it in the book first.

## Status

- [x] Skeleton: the Go module and the packages of the book's layout, the flake
      (release and test builds, the book at the pinned spec, the dev shell's
      tools), and the lint, test and build stages of the pipeline.
- [x] The code: every command and plugin mode, the CTAP2 client over hidraw
      and the test seam, attestation, the sandbox and secret buffers, with
      unit, fuzz and end-to-end tests (real age and rage) against the spec's
      mock authenticator.
- [x] The sast and vuln stages: gosec, semgrep with `.semgrep/`, gitleaks
      with `.gitleaks.toml` (no UUID, so no AAGUID), govulncheck, vulnix with
      `vulnix-whitelist.toml`, and the SBOMs.
- [x] Conformance: `checks.conformance` and `test:conformance` run the spec's
      harness at the pinned revision; the mock follows CTAP 2.1's token
      consumption.
- [x] Hardware: spike ctap-conformance and mlockall's measurement against the
      dev key.
- [x] Hardware: the final build on two YubiKey 5C and a YubiKey Bio, by hand:
      touch selection, the two-key loop, sops, every fresh-token path and the
      Bio's prompts.
- [ ] The hardware suite as the spec's harness against a real key, and
      `ci.sh --hardware`.

## Waiting for what they check

Each arrives with the first thing it has to check:

- `testdata/fuzz/`, with the first regression a fuzz target finds.
- `dast:vm`, once the spec's virtual-key VM test exists.
- `renovate.json`, and the tag pipeline's release.

## Hosting

Each step is outward-facing and is confirmed with the user first.

1. [x] The user makes the initial commit.
2. [x] `nixipi/age-plugin-fido2-rk` on GitLab; no pipeline until the NixIPI
       group runner exists.
3. [ ] The GitHub mirror, which does not exist yet.
