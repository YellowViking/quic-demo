#!/bin/bash
# Removes the Hysteria client, its menu bar icon and its login items from macOS.
set -uo pipefail
domain="gui/$(id -u)"
agents="$HOME/Library/LaunchAgents"
for label in org.hysteria.tray org.hysteria.client; do
  launchctl bootout "$domain/$label" 2>/dev/null
  rm -f "$agents/$label.plist"
done
rm -rf "$HOME/Library/Application Support/Hysteria"
echo "Hysteria client removed."
