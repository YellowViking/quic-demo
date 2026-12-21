#!/bin/bash
# Run inside WSL. Syntax-checks the shell scripts, initialises the git repo if
# needed, stages everything and reports what would be committed.
# With "commit <name> <email>" as arguments it also makes the commit.
set -uo pipefail
cd "$(dirname "$0")/.."
echo "== shell syntax"
for f in deploy/*.sh mac-client/*.sh; do bash -n "$f" && echo "ok  $f" || echo "BAD $f"; done
echo "== git"
[ -d .git ] || git init -q -b main
git config core.fileMode false
git config core.autocrlf false
git add -A
echo "files staged: $(git diff --cached --name-only | wc -l)"
echo "== ignored (must include config.env and target/)"
git status --ignored --short | grep '^!!' | sed 's/^/  /'
echo "== scan of staged files for personal or secret values"
git grep --cached -n -I -E 'buyuchen|Users.Desti|173\.255\.250|2600:3c01|hysteria2://[0-9a-f]{16}' -- . ':!deploy/prepare-repo.sh' && echo "^^ review these" || echo "none found"
if [ "${1:-}" = commit ]; then
  git config user.name "$2"
  git config user.email "$3"
  if git diff --cached --quiet; then echo "nothing new to commit"; else
    git commit -q -m "${4:-QUIC explainer, raw QUIC client, and a Hysteria 2 proxy setup}" && echo "committed"
  fi
  git log --oneline -n 3
fi
