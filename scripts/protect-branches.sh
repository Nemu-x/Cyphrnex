#!/bin/sh
# Applies the rules in .github/rulesets. Needs admin rights, and either a public
# repository or a paid GitHub plan. Running it again updates the rules.
set -eu
cd "$(dirname "$0")/../.github/rulesets"
existing=$(gh api 'repos/{owner}/{repo}/rulesets' --jq '.[] | "\(.id) \(.name)"')
for file in main.json tags.json; do
  name=$(sed -n 's/^  "name": "\(.*\)",$/\1/p' "$file")
  id=$(printf '%s\n' "$existing" | sed -n "s/^\([0-9]*\) $name\$/\1/p")
  if [ -n "$id" ]; then
    gh api --method PUT "repos/{owner}/{repo}/rulesets/$id" --input "$file" --silent
  else
    gh api --method POST 'repos/{owner}/{repo}/rulesets' --input "$file" --silent
  fi
  echo "Applied: $name"
done
