#!/bin/bash
# Usage (inside WSL or any shell with SSH access): bash run-remote.sh <script.sh>
# Runs a script from this folder on the server over SSH, with the settings
# from config.env placed in front of it.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
[ -f "$here/config.env" ] || { echo "Copy config.env.example to config.env and fill it in."; exit 1; }
. <(tr -d '\r' < "$here/config.env")
{
  printf 'DOMAIN=%q\nCERT_DIR=%q\n' "$HY_DOMAIN" "$HY_CERT_DIR"
  tr -d '\r' < "$here/$1"
} | ssh -o BatchMode=yes -o ConnectTimeout=15 "$HY_SSH" bash -s
