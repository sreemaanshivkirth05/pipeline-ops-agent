#!/usr/bin/env bash
# Set the git identity for this repo and rewrite any commits that were
# made before it was configured.
#
#   ./scripts/set-author.sh "Your Name" "you@example.com"
#
# Run this once, BEFORE the first push. Rewriting history after pushing
# forces everyone else to reset, and on a solo portfolio repo it still
# means a force-push that looks careless.
#
# Commits authored as UNSET-AUTHOR are placeholders created while the
# identity was unknown; this rewrites them to you and leaves any commit
# already carrying a real author untouched.
set -euo pipefail

NAME=${1:-}
EMAIL=${2:-}

if [[ -z "$NAME" || -z "$EMAIL" ]]; then
  cat >&2 <<EOF
usage: $0 "Your Name" "you@example.com"

Tip: to keep your personal address private while still linking commits
to your GitHub profile, use your GitHub noreply address:
    ID+username@users.noreply.github.com
(find it under GitHub -> Settings -> Emails)
EOF
  exit 2
fi

git config user.name  "$NAME"
git config user.email "$EMAIL"
echo "local identity set: $NAME <$EMAIL>"

# NOTE: do not write this as `git log ... | grep -q`. With
# `set -o pipefail`, grep -q exits as soon as it matches, git log gets
# SIGPIPE, and the pipeline reports failure *because* a match was found
# -- inverting the test. grep -c consumes all input, so it is safe.
placeholders=$(git log --format='%an' | grep -c '^UNSET-AUTHOR$' || true)

if [[ "$placeholders" -eq 0 ]]; then
  echo "no placeholder commits to rewrite"
  exit 0
fi
echo "found $placeholders placeholder commit(s)"

echo "rewriting placeholder commits..."

# env-filter keeps committer and author dates as they were; only the
# name and email change. No fabricated timestamps.
FILTER_BRANCH_SQUELCH_WARNING=1 \
git filter-branch -f --env-filter "
  if [ \"\$GIT_AUTHOR_NAME\" = 'UNSET-AUTHOR' ]; then
    export GIT_AUTHOR_NAME='$NAME'
    export GIT_AUTHOR_EMAIL='$EMAIL'
  fi
  if [ \"\$GIT_COMMITTER_NAME\" = 'UNSET-AUTHOR' ]; then
    export GIT_COMMITTER_NAME='$NAME'
    export GIT_COMMITTER_EMAIL='$EMAIL'
  fi
" -- --all

rm -rf .git/refs/original
echo
echo "done. verify with:  git log --format='%h %an <%ae> %s'"
