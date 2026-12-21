#!/bin/bash
# Run inside WSL: bash push.sh <owner/repo>
# Pushes main to GitHub over HTTPS. The token comes from the GH_TOKEN
# environment variable for this one command and is not stored anywhere.
set -euo pipefail
cd "$(dirname "$0")/.."
repo="${1:?usage: push.sh owner/repo}"
: "${GH_TOKEN:?GH_TOKEN is not set}"
askpass="$(mktemp)"; trap 'rm -f "$askpass"' EXIT
cat > "$askpass" <<'EOF'
#!/bin/sh
case "$1" in Username*) echo x-access-token ;; *) echo "$GH_TOKEN" ;; esac
EOF
chmod 700 "$askpass"
git remote remove origin 2>/dev/null || true
git remote add origin "https://github.com/$repo.git"
GIT_ASKPASS="$askpass" GIT_TERMINAL_PROMPT=0 git -c credential.helper= push -u origin main
git status -sb | head -1
