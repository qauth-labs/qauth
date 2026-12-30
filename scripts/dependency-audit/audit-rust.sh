#!/usr/bin/env bash
# Audit Rust lockfiles with `cargo audit` and `cargo deny` and save what each
# prints (#1812). issue.mjs reads the reports.
#
# <list> names the lockfiles, one a line, from the repository's root. The
# reports of a lockfile go to its own directory under <work-directory>:
# audit.json and deny.json.
#
# The two commands are those of the gate in crypto-native.yml, run in the
# lockfile's directory as there, so they read the same deny.toml. Here they
# print JSON, and `cargo deny` checks nothing but the advisories. `--locked`
# keeps it from checking other versions than the lockfile's, and `--workspace`
# has it check every member's crates where the root is a package too.
#
# Both tools exit with an error for an advisory and for a check that failed
# alike; issue.mjs tells them apart by the reports, and refuses one it cannot
# read.
#
# `cargo deny` prints its report to stderr. The first `cargo` in a directory
# with a rust-toolchain.toml installs that toolchain and says so there, so
# another command goes first.
#
# Usage, at the repository's root:
#   scripts/dependency-audit/audit-rust.sh <list> <work-directory>
set -euo pipefail

list=$1
mkdir -p "$2"
work=$(cd "$2" && pwd)

mapfile -t lockfiles < "$list"
for lockfile in "${lockfiles[@]}"; do
  [ -n "$lockfile" ] || continue
  directory=$(dirname "$lockfile")
  reports="$work/$directory"
  mkdir -p "$reports"
  (
    cd "$directory"
    cargo --version >&2
    cargo audit --json --deny warnings --file Cargo.lock \
      > "$reports/audit.json" || true
    cargo deny --all-features --workspace --locked --format json \
      check advisories \
      2> "$reports/deny.json" || true
  )
done
