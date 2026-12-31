#!/usr/bin/env bash
#
# Scan the commits a pull request adds for secrets, with gitleaks (#1544). CI's
# `gitleaks` job runs it. The commit hook (lefthook.yml) scans the staged
# changes with the same rules, but only where the hook and the gitleaks binary
# are installed.
#
# HEAD must be the pull request's test merge commit, which the CI job's
# checkout step checks out: its first parent is the base branch, its second
# the pull request's head. There are two scans, and a third where the pull
# request has a merge of three or more commits (MERGES_OF_MANY below):
#
#   1. Every commit the head has and the base does not, one by one. A key that
#      a later commit removed is still in the history, so it is found too. Of a
#      merge commit it reads what the merge itself added, for example while
#      resolving a conflict (MERGES below).
#   2. The test merge commit against the base: what the pull request adds as a
#      whole.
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

# How `git log -p` shows a merge commit, which it leaves out by default: git
# makes the merge again and shows what the commit has beyond that. The commits
# the merge brought in are not shown again. They are the pull request's own,
# which the scan reads one by one, or the base branch's.
#
# A diff against the first parent (#1862) would show a merge of main with all
# that main brought. .gitleaksignore names a false positive by the line it was
# added at, and main may have moved it since: the scan would then fail a pull
# request over a line it never touched.
MERGES=--diff-merges=remerge
# git makes no merge of three or more commits again, and says so only in its
# output. Those are read against their first parent, with all that the other
# parents brought.
MERGES_OF_MANY='--diff-merges=first-parent --min-parents=3'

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
# gitleaks exits 0 when git could not read the repository, or stopped before the
# last commit, and only logs the error. So a run that logged one fails here, and
# so does one that read no commit, unless there was nothing to read.
#
# To make a merge again, git writes objects. The checkout is read-only, so they
# go to a file system in memory, and git reads the checkout's own beside them.
#
# In a file that had a conflict in a merge, gitleaks reports the path as
# `b/<file>`, which no line of .gitleaksignore names. So it also gets a copy of
# the list with that prefix.
gitleaks() {
  local log ignored status=0
  log="$(mktemp)"
  ignored="$(mktemp)"
  if [ -f "$1/.gitleaksignore" ]; then
    sed -n 's|^[^#].*|b/&|p' "$1/.gitleaksignore" > "$ignored"
  fi
  docker run --rm --network none --user "$(container_user)" \
    --volume "$1:/repo:ro" --volume "$ignored:/gitleaksignore:ro" \
    --workdir /repo --tmpfs /tmp:mode=1777 \
    --env GIT_OBJECT_DIRECTORY=/tmp \
    --env GIT_ALTERNATE_OBJECT_DIRECTORIES=/repo/.git/objects "$IMAGE" \
    git --redact --verbose --no-banner --no-color --exit-code="$FOUND" \
    --gitleaks-ignore-path=/gitleaksignore --log-opts="$2" \
    > "$log" 2>&1 || status=$?
  cat "$log"
  if [ "$status" -eq 0 ] && grep -q ' ERR ' "$log"; then
    echo "::error::gitleaks did not read all of the commits '$2'" >&2
    status=1
  fi
  if [ "$status" -eq 0 ] && ! grep -Eq '(^|[^0-9])[1-9][0-9]* commits scanned' "$log" \
    && adds_text "$1" "$2"; then
    echo "::error::gitleaks read none of the commits '$2'" >&2
    status=1
  fi
  rm -f "$log" "$ignored"
  return "$status"
}

# scan <repository>: every scan, so one run reports every finding. Returns 0
# only when all ran and found nothing.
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
  gitleaks "$repository" "$MERGES $base..$head" || status=$?
  if [ -n "$(git -C "$repository" rev-list -n 1 --min-parents=3 "$base..$head")" ]; then
    echo "Scanning the merges of three or more commits in $base..$head"
    gitleaks "$repository" "$MERGES_OF_MANY $base..$head" || status=$?
  fi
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

# add_key <repository> <key file> <message>: commits the key, also as the end
# of a merge that waits for its commit.
add_key() {
  cp "$2" "$1/key.pem"
  test_git "$1" add key.pem
  test_git "$1" commit --quiet --message="$3"
}

# remove_key <repository>: removes it again, in a commit of its own.
remove_key() {
  test_git "$1" rm --quiet key.pem
  test_git "$1" commit --quiet --message='remove the key'
}

# make_pull_request <kind> <repository> <key file>: a repository whose HEAD is
# the merge commit of a pull request of that kind.
make_pull_request() {
  local kind="$1" repository="$2" key="$3"
  mkdir "$repository"
  test_git "$repository" init --quiet --initial-branch=main
  echo 'A line both branches change.' > "$repository/shared.txt"
  test_git "$repository" add shared.txt
  test_git "$repository" commit --quiet --message='base'
  test_git "$repository" switch --quiet --create topic
  echo 'No secret here.' > "$repository/notes.txt"
  test_git "$repository" add notes.txt
  test_git "$repository" commit --quiet --message='add notes'

  case "$kind" in
    clean) ;;
    removed-key)
      add_key "$repository" "$key" 'add a key'
      remove_key "$repository"
      ;;
    key-in-a-merge | removed-key-in-a-merge)
      test_git "$repository" switch --quiet main
      test_git "$repository" commit --quiet --allow-empty --message='main moves on'
      test_git "$repository" switch --quiet topic
      test_git "$repository" merge --quiet --no-ff --no-commit main
      add_key "$repository" "$key" 'merge main, and add a key'
      [ "$kind" = key-in-a-merge ] || remove_key "$repository"
      ;;
    unreadable-commit)
      add_key "$repository" "$key" 'add a key'
      local blob
      blob="$(test_git "$repository" rev-parse HEAD:key.pem)"
      remove_key "$repository"
      # git reads the newest commit first, so it stops after this one.
      echo 'Still no secret.' >> "$repository/notes.txt"
      test_git "$repository" commit --quiet --all --message='add to the notes'
      rm -f "$repository/.git/objects/${blob:0:2}/${blob:2}"
      ;;
    removed-key-in-a-conflict | accepted-key-in-a-conflict)
      echo 'The line as the topic has it.' > "$repository/shared.txt"
      test_git "$repository" commit --quiet --all --message='change the line'
      test_git "$repository" switch --quiet main
      echo 'The line as main has it.' > "$repository/shared.txt"
      test_git "$repository" commit --quiet --all --message='change it too'
      test_git "$repository" switch --quiet topic
      if test_git "$repository" merge --quiet main > /dev/null; then
        fail "the merge of the test pull request '$kind' has no conflict"
      fi
      cp "$key" "$repository/shared.txt"
      if [ "$kind" = accepted-key-in-a-conflict ]; then
        echo 'shared.txt:private-key:1' > "$repository/.gitleaksignore"
        test_git "$repository" add .gitleaksignore
      fi
      test_git "$repository" commit --quiet --all --message='merge main, with a key'
      if [ "$kind" = removed-key-in-a-conflict ]; then
        echo 'The line of both.' > "$repository/shared.txt"
        test_git "$repository" commit --quiet --all --message='remove the key'
      fi
      ;;
    removed-key-in-a-merge-of-many)
      local branch
      for branch in one two; do
        test_git "$repository" switch --quiet --create "$branch" main
        echo "$branch" > "$repository/$branch.txt"
        test_git "$repository" add "$branch.txt"
        test_git "$repository" commit --quiet --message="add $branch"
      done
      test_git "$repository" switch --quiet topic
      test_git "$repository" merge --quiet --no-commit one two > /dev/null
      add_key "$repository" "$key" 'merge two branches, and add a key'
      remove_key "$repository"
      ;;
    accepted-key-of-main)
      # main lists the key at the line it was added at, and moves it later.
      test_git "$repository" switch --quiet main
      cp "$key" "$repository/accepted.pem"
      echo 'accepted.pem:private-key:1' > "$repository/.gitleaksignore"
      test_git "$repository" add accepted.pem .gitleaksignore
      test_git "$repository" commit --quiet --message='add an accepted key'
      { echo 'A line above it.' && cat "$key"; } > "$repository/accepted.pem"
      test_git "$repository" commit --quiet --all --message='move the key'
      test_git "$repository" switch --quiet topic
      test_git "$repository" merge --quiet --no-ff --message='merge main' main
      ;;
  esac

  test_git "$repository" switch --quiet main
  test_git "$repository" merge --quiet --no-ff --message='merge the pull request' topic
}

# A pull request with a test key is found, in any scan, and one whose key is
# accepted passes, as does one without a key. One that git cannot read to the
# end fails, with gitleaks's own status for an error. The key is generated here, so no file of this repository
# holds one.
self_test() {
  WORK_DIR="$(mktemp -d)"
  trap 'rm -rf "$WORK_DIR"' EXIT
  openssl genrsa -out "$WORK_DIR/key.pem" 2048 2> /dev/null

  local kind expected status
  for kind in clean removed-key unreadable-commit \
    key-in-a-merge removed-key-in-a-merge removed-key-in-a-merge-of-many \
    removed-key-in-a-conflict accepted-key-in-a-conflict accepted-key-of-main; do
    case "$kind" in
      clean | accepted-key-*) expected=0 ;;
      unreadable-commit) expected=1 ;;
      *) expected="$FOUND" ;;
    esac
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
