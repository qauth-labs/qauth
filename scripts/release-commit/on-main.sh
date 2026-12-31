#!/usr/bin/env bash
# Refuse to release a commit that is not on `main` (#1858).
#
# The first job of release-images.yml, release-npm.yml and crypto-native.yml
# runs this on a release tag, before anything is built or staged. A release is
# what `main` holds: a tag on another branch would sign and publish code that
# no pull request brought there.
#
# It catches a mistake, not an attack: the script and the workflows come from
# the tagged commit itself, which can change both. The gate is the repository's
# two tag rules (RELEASING.md, "One-time setup"): only an administrator creates
# a release tag, and nobody moves or deletes one.
#
# It asks the clone it runs in, so the checkout has to bring the whole history
# of `main`; the contents of the files are not needed. A shallow clone may lack
# the commits between the two, and git then answers no for a commit that is on
# `main`, so a shallow clone is refused as one that cannot tell.
#
# Exit codes:
#   0  the commit is on `main`
#   1  it is not
#   2  that cannot be told: no such commit, no `main`, or a shallow clone
#
# Usage, in the repository:
#   bash scripts/release-commit/on-main.sh <commit>
set -euo pipefail

# The full name: a tag or a branch called `origin/main` is another ref.
MAIN=refs/remotes/origin/main

cannot_tell() {
  echo "::error::release-commit: $1" >&2
  exit 2
}

[ "$#" -eq 1 ] || cannot_tell 'usage: bash scripts/release-commit/on-main.sh <commit>'

[ "$(git rev-parse --is-shallow-repository)" = false ] ||
  cannot_tell 'this clone is shallow, so it cannot tell whether the commit is on main; check out with fetch-depth: 0'
commit="$(git rev-parse --verify --quiet "$1^{commit}")" ||
  cannot_tell "there is no commit $1"
main="$(git rev-parse --verify --quiet "$MAIN^{commit}")" ||
  cannot_tell "this clone has no $MAIN"

status=0
git merge-base --is-ancestor "$commit" "$main" || status=$?
case "$status" in
  0) echo "release-commit: $commit is on main" ;;
  1)
    echo "::error::release-commit: $commit is not on main; tag a commit of main (RELEASING.md)" >&2
    exit 1
    ;;
  *) cannot_tell "git could not compare $commit with main" ;;
esac
