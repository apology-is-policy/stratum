#!/bin/sh
# tlc-heavy-issue.sh: say on GitHub that a weekly tlc-heavy run is red.
#
# One open issue carries every red run: the first opens it, each later one
# comments on it until someone closes it. Needs gh, and in the environment
# GH_TOKEN, REPO (owner/name), RUN_ID and RUN_URL.
set -eu

TITLE="tlc-heavy: a weekly run is red"

jobs=$(gh api --paginate "repos/$REPO/actions/runs/$RUN_ID/jobs?per_page=100" \
    --jq '.jobs[] | select(.conclusion == "failure" or .conclusion == "timed_out"
                           or .conclusion == "cancelled")
          | "- \(.name): \(.conclusion)"')
[ -n "$jobs" ] || jobs="- (no job of the run says it failed; read the run)"

body="The weekly run of the HEAVY specs is red: $RUN_URL

$jobs

A mutant that no longer stops on its EXPECT line fails here too. Run one
again with \`tools/tlc-matrix.py run-one JAR CFG\`."

open=$(gh issue list --repo "$REPO" --state open --limit 200 \
    --json number,title \
    --jq "map(select(.title == \"$TITLE\")) | .[0].number // empty")
if [ -n "$open" ]; then
    gh issue comment "$open" --repo "$REPO" --body "$body"
else
    gh issue create --repo "$REPO" --title "$TITLE" --body "$body"
fi
