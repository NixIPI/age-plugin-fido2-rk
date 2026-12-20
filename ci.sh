#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jaxxen

# Runs the jobs the pipeline file defines, taken from that file, so the command
# list lives in one place. A job runs here when its stage is lint, test, sast,
# build, vuln or dast, it carries no rules, and every tag it needs is available
# locally.
# The commands run unsandboxed as you, so a pipeline that differs from
# origin/main is shown and confirmed first.

set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"

pipeline=.gitlab-ci.yml

query() {
    nix run --inputs-from . nixpkgs#yq-go -- eval "$1" "$pipeline"
}

local_tags='["nix"]'
if [ -w /dev/kvm ]; then
    local_tags='["nix", "kvm"]'
fi

job='to_entries | .[]
  | select(.key | test("^[.]") | not)
  | select(.value | tag == "!!map")
  | select(.value | has("script"))'
here='(.value.stage | test("^(lint|test|sast|build|vuln|dast)$"))
  and (.value | has("rules") | not)
  and ((((.value.tags // []) - '"$local_tags"') | length) == 0)'

steps="$(query "[$job | select($here) | \"echo; echo '» \" + .key + \"'\" + \"\n\" + (.value.script | join(\"\n\"))] | join(\"\n\")")"
skipped="$(query "[$job | select(($here) | not) | .key] | join(\" \")")"

ref=origin/main
if git rev-parse --verify --quiet "$ref" >/dev/null &&
    ! git diff --quiet "$ref" -- "$pipeline"; then
    echo "$pipeline differs from $ref; these commands will run as $(whoami):"
    printf '%s\n' "----------------------------------------" "$steps" "----------------------------------------"
    [ -t 0 ] || {
        echo "refusing to run a modified pipeline non-interactively"
        exit 1
    }
    read -rp "Proceed? [y/N] " reply
    [ "$reply" = y ] || [ "$reply" = Y ] || {
        echo "aborted"
        exit 1
    }
fi

bash -euo pipefail <<<"$steps"

echo
if [ -n "$skipped" ]; then
    echo "skipped, needing a pipeline of their own: $skipped"
fi
echo "local CI passed"
