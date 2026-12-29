#!/usr/bin/env bash
#
# Scan the commits a pull request adds for secrets, with gitleaks (#1544). CI's
# `gitleaks` job runs it. The commit hook (lefthook.yml) scans the staged
# changes with the same rules, but only where the hook and the gitleaks binary
# are installed.
#
# HEAD must be the pull request's test merge commit, which the CI job's
# checkout step checks out: its first parent is the base branch, its second
# the pull request's head. There are two scans:
#
#   1. Every commit the head has and the base does not, one by one. A key that
#      a later commit removed is still in the history, so it is found too.
#   2. The merge commit against the base. gitleaks reads `git log -p`, which
#      shows no diff for a merge commit, so scan 1 cannot see a key that came
#      in with a merge, for example while resolving a conflict.
#
# Usage (needs Docker):
#   bash scripts/secret-scan.sh              scan this checkout, with its full
#                                            history
#   bash scripts/secret-scan.sh --self-test  check that a test key is found, in
#                                            pull requests made for the test

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# Pinned by digest (#1547): its publisher can push the tag again, and a
# replaced image could hide a finding. It could not take or change anything:
# the container gets no network, no token and a read-only checkout.
IMAGE=ghcr.io/gitleaks/gitleaks:v8.30.0@sha256:691af3c7c5a48b16f187ce3446d5f194838f91238f27270ed36eef6359a574d9

# The exit status for a finding. gitleaks's own default is 1, which it also
# exits with on an error, so the self-test could not tell the two apart.
FOUND=3

fail() {
  echo "::error::$*" >&2
  exit 1
}

# container_user: the user in the container who owns the mounted checkout. git
# refuses a repository that belongs to someone else. Rootless Docker maps the
# user who runs it to the container's root.
container_user() {
  if docker info --format '{{.SecurityOptions}}' | grep -q 'name=rootless'; then
    echo 0:0
  else
    echo "$(id -u):$(id -g)"
  fi
}

# adds_text <repository> <git log options>: whether a commit there adds a line
# of text. gitleaks counts only those, not an empty commit or a deletion.
adds_text() {
  # shellcheck disable=SC2086 # git log options, as gitleaks splits them
  [ -n "$(git -C "$1" log --numstat --format= $2 | awk '$1 + 0 > 0' | head -n 1)" ]
}

# gitleaks <repository> <git log options>
#
# gitleaks exits 0 when git could not read the repository, so a run that read
# no commit fails here, unless there was nothing to read.
gitleaks() {
  local log status=0
  log="$(mktemp)"
  docker run --rm --network none --user "$(container_user)" \
    --volume "$1:/repo:ro" --workdir /repo "$IMAGE" \
    git --redact --verbose --no-banner --no-color --exit-code="$FOUND" --log-opts="$2" \
    > "$log" 2>&1 || status=$?
  cat "$log"
  if [ "$status" -eq 0 ] && ! grep -Eq '(^|[^0-9])[1-9][0-9]* commits scanned' "$log" \
    && adds_text "$1" "$2"; then
    echo "::error::gitleaks read none of the commits '$2'" >&2
    status=1
  fi
  rm -f "$log"
  return "$status"
}

# scan <repository>: both scans, so one run reports every finding. Returns 0
# only when both ran and found nothing.
scan() {
  local repository="$1" base head merge status=0

  # A missing parent or commit would make the range below empty or too short,
  # and the scan green with commits unread.
  if [ "$(git -C "$repository" rev-parse --is-shallow-repository)" != false ]; then
    fail "$repository is a shallow clone; the scan needs the full history (fetch-depth: 0)"
  fi
  if ! merge="$(git -C "$repository" rev-parse --verify --quiet HEAD)" \
    || ! base="$(git -C "$repository" rev-parse --verify --quiet 'HEAD^1')" \
    || ! head="$(git -C "$repository" rev-parse --verify --quiet 'HEAD^2')"; then
    fail "HEAD of $repository is not a merge commit; check out the pull request's merge commit"
  fi

  echo "Scanning the commits $base..$head"
  gitleaks "$repository" "$base..$head" || status=$?
  echo "Scanning the merge $merge against its base"
  gitleaks "$repository" "--first-parent -1 $merge" || status=$?
  return "$status"
}

# test_git <repository> <git arguments>: git without this machine's settings
# (signing, hooks), as an author of its own.
test_git() {
  local repository="$1"
  shift
  GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null git -C "$repository" \
    -c user.name=self-test -c user.email=self-test@localhost "$@"
}

# make_pull_request <kind> <repository> <key file>: a repository whose HEAD is
# the merge commit of a pull request of that kind.
make_pull_request() {
  local kind="$1" repository="$2" key="$3"
  mkdir "$repository"
  test_git "$repository" init --quiet --initial-branch=main
  test_git "$repository" commit --quiet --allow-empty --message='base'
  test_git "$repository" switch --quiet --create topic
  echo 'No secret here.' > "$repository/notes.txt"
  test_git "$repository" add notes.txt
  test_git "$repository" commit --quiet --message='add notes'

  case "$kind" in
    clean) ;;
    removed-key)
      cp "$key" "$repository/key.pem"
      test_git "$repository" add key.pem
      test_git "$repository" commit --quiet --message='add a key'
      test_git "$repository" rm --quiet key.pem
      test_git "$repository" commit --quiet --message='remove the key'
      ;;
    key-in-a-merge)
      test_git "$repository" switch --quiet main
      test_git "$repository" commit --quiet --allow-empty --message='main moves on'
      test_git "$repository" switch --quiet topic
      test_git "$repository" merge --quiet --no-ff --no-commit main
      cp "$key" "$repository/key.pem"
      test_git "$repository" add key.pem
      test_git "$repository" commit --quiet --message='merge main, and add a key'
      ;;
  esac

  test_git "$repository" switch --quiet main
  test_git "$repository" merge --quiet --no-ff --message='merge the pull request' topic
}

# A pull request with a test key is found, in either scan, and one without a
# key passes. The key is generated here, so no file of this repository holds
# one.
self_test() {
  WORK_DIR="$(mktemp -d)"
  trap 'rm -rf "$WORK_DIR"' EXIT
  openssl genrsa -out "$WORK_DIR/key.pem" 2048 2> /dev/null

  local kind expected status
  for kind in clean removed-key key-in-a-merge; do
    expected="$FOUND"
    [ "$kind" != clean ] || expected=0
    make_pull_request "$kind" "$WORK_DIR/$kind" "$WORK_DIR/key.pem"
    echo "--- Self-test: $kind, expecting exit status $expected"
    status=0
    scan "$WORK_DIR/$kind" || status=$?
    if [ "$status" -ne "$expected" ]; then
      fail "the scan of the test pull request '$kind' exited with $status, expected $expected"
    fi
  done
  echo 'Self-test passed: the scan finds a test key, and passes a pull request without one.'
}

case "${1:-}" in
  --self-test)
    self_test
    ;;
  '')
    status=0
    scan "$REPO_ROOT" || status=$?
    if [ "$status" -eq "$FOUND" ]; then
      fail 'gitleaks found a secret in this pull request. Removing it in a later commit is not enough: see "Pull requests" in CONTRIBUTING.md.'
    fi
    exit "$status"
    ;;
  *)
    fail "unknown argument: $1 (usage: secret-scan.sh [--self-test])"
    ;;
esac
