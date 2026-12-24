#!/usr/bin/env bash
# Audit a change against its base and run the gate on the reports (#1552).
#
# HEAD is the change merged into its base branch, as GitHub checks a pull
# request out, so its first parent, HEAD^1, is that branch without the change.
# A change that touches neither file `pnpm audit` reads brings no advisory, so
# its base is not audited, and a registry that does not answer does not fail it.
#
# Each <tree> is a further checkout whose advisories the change does not answer
# for; one that does not exist is passed over. CI gives main's when the base is
# another branch: a stacked pull request may have taken in main when its base
# has not.
#
# The change is audited first: an advisory published while this runs is then in
# the later reports as well. `--audit-level info` asks for every severity, so an
# `auditLevel` in pnpm-workspace.yaml cannot leave an advisory out of a report.
# `pnpm audit` exits 1 for an advisory and for an error alike; the gate tells
# them apart by the report, and refuses one it cannot read.
#
# The gate's summary goes to stdout, its annotations and pnpm's errors to
# stderr, and its exit code is this script's.
#
# Usage, at the repository's root, with an empty directory to work in:
#   scripts/dependency-audit/audit-change.sh <work-directory> [<tree>...]
set -euo pipefail

work=$1
shift

audit() {
  (cd "$1" && pnpm audit --json --audit-level info) > "$2" || true
}

audit . "$work/change.json"
reports=("$work/change.json")
if ! git diff --quiet HEAD^1 HEAD -- pnpm-lock.yaml pnpm-workspace.yaml; then
  git worktree add --quiet --detach "$work/base" HEAD^1
  for tree in "$work/base" "$@"; do
    [ -d "$tree" ] || continue
    report="$work/base-${#reports[@]}.json"
    audit "$tree" "$report"
    reports+=("$report")
  done
fi

node "$(dirname "$0")/gate.mjs" "${reports[@]}"
