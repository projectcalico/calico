#!/usr/bin/env bash
# Usage: ci-notify-outcome.sh <body of GET commits/{sha}/status>
# Prints {"state", "failed": [workflows], "key"}: the worst ArgoCI result, or "pending" while any runs.

# key hashes the results seen, so concurrent finishes share it and a rerun changes it.
set -o errexit -o nounset -o pipefail

status_json="${1:?usage: $0 <status.json>}"

# A "/basic" context is the basic-ci tier gate, not a workflow result: it stays
# pending until the label is removed.
argo="$(jq -c '
  [(.statuses // [])[]
   | select((.context // "") | startswith("continuous-integration/"))
   | select((.context // "") | endswith("/basic") | not)
   | {wf: (.context | ltrimstr("continuous-integration/")),
      state, updated_at: (.updated_at // "")}]
  | sort_by(.wf)' "$status_json")"

key="$(printf '%s' "$argo" | sha256sum | cut -c1-40)"

jq -c --arg key "$key" '
  (map(.state)) as $s
  | {state: (if ($s | length) == 0 or any($s[]; . == "pending") then "pending"
             elif any($s[]; . == "error") then "error"
             elif any($s[]; . == "failure") then "failure"
             else "success" end),
     failed: [.[] | select(.state != "success" and .state != "pending") | .wf],
     key: $key}' <<<"$argo"
