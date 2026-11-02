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

- [x] Skeleton: the Go module and the packages of the book's layout, a stub
      command, the flake (release and test builds, the book at the pinned
      spec, the dev shell's tools), and the lint, test and build stages of the
      pipeline.
- [ ] The code. The spikes able to reshape the design are done; ctap-conformance
      and mlockall's measurement run against it.

## Waiting for what they check

Each arrives with the first thing it has to check:

- `go.sum`, `vendor/` and their `REUSE.toml` annotations, with the first
  dependency. Vendored code keeps its own licenses.
- `testdata/fuzz/` and `test:fuzz-smoke`, with the first fuzz target.
- `test:conformance`, once the spec's harness exists, and `ci.sh --hardware`
  with the hardware suite.
- `sast:gosec`, `sast:semgrep` with `.semgrep/`, and `sast:secrets` with
  `.gitleaks.toml`.
- `vuln:go`, `vuln:nix` with `vulnix-whitelist.toml`, and `vuln:sbom`.
- `dast:vm`, once the spec's virtual-key VM test exists.
- `renovate.json`, and the tag pipeline's release.

## Hosting

Each step is outward-facing and is confirmed with the user first.

1. [x] The user makes the initial commit.
2. [x] `nixipi/age-plugin-fido2-rk` on GitLab; no pipeline until the NixIPI
       group runner exists.
3. [ ] The GitHub mirror, which does not exist yet.
