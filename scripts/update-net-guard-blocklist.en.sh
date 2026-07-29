#!/usr/bin/env bash
# Generates a blocklist.conf for net_guard from the Spamhaus DROP list,
# preserving manual entries and respecting a fixed capacity cap.
#
# THE LESSON BEHIND THE CAP (see audits/firewall-application-control/ for the
# full incident): the BPF map that loads this blocklist has a FIXED capacity
# set at compile time (`max_entries`). Going over the limit is not "ignore the
# excess and move on" -- the process was observed treating this as a FATAL
# error and exiting, and since systemd auto-restarts it (`Restart=on-failure`),
# the process tries to reload the whole file, fails at the same point, exits
# again -- an infinite crash loop, enforcement never stable. That's why this
# script deliberately trims the total, instead of assuming "more entries" is
# always safe just because the file format is correct.
#
# Usage: update-net-guard-blocklist.en.sh [max_entries_spamhaus] > blocklist.conf
# Then: sudo cp blocklist.conf /etc/net_guard/blocklist.conf && sudo systemctl restart net_guard
#
# Implementation note: all explanatory text below goes to stderr (>&2), never
# to stdout -- stdout is redirected to the actual blocklist file
# (`> blocklist.conf`), so any `echo` without explicit redirection would end
# up as an invalid line inside the rules file itself.

set -euo pipefail

MAX_SPAMHAUS="${1:-999}"
MANUAL_ENTRIES=(
    "1.1.1.1"
)

echo "Generating blocklist: ${MAX_SPAMHAUS} Spamhaus DROP entries + ${#MANUAL_ENTRIES[@]} manual." >&2
echo "Adjust the cap by testing your BPF map's real capacity before raising it --" >&2
echo "don't assume a limit observed in an old audit still holds for your version/config." >&2

tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT

curl -sL --max-time 15 https://www.spamhaus.org/drop/drop.txt -o "$tmp"

echo "# net_guard blocklist"
echo "# One rule per line: IPv4 or IPv4/prefixlen. Blank lines and '#' are ignored."
echo "#"
echo "# --- manual entries ---"
for e in "${MANUAL_ENTRIES[@]}"; do
    echo "$e"
done
echo
echo "# --- Spamhaus DROP list (hijacked/organized-crime netblocks) ---"
echo "# Source: https://www.spamhaus.org/drop/drop.txt"
echo "# Downloaded at: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "# CAPPED at $MAX_SPAMHAUS entries -- see the warning at the top of this file about BPF map capacity"
grep -oE '^[0-9]{1,3}(\.[0-9]{1,3}){3}(/[0-9]{1,2})?' "$tmp" | head -n "$MAX_SPAMHAUS"

echo "OK: blocklist generated. Review the file before installing it; restart the service" >&2
echo "and confirm 'NRestarts=0' afterward -- a climbing restart counter is the" >&2
echo "signal that the new total still overflowed the map's capacity." >&2
