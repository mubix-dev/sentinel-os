#!/usr/bin/env bash
LOG="${1:-/var/log/sentinel/events.log}"
[[ -r "$LOG" ]] || { echo "Cannot read $LOG"; exit 1; }

section() { echo -e "\n-- $1"; }

show_matches() {
    local out
    out=$(grep -o "$1" "$LOG" | sed -e "s/^$2//" -e "s/${3:-}\$//" | sort | uniq -c | sort -rn)
    [[ -n "$out" ]] && echo "$out" || echo "none"
}

echo "== SentinelOS event report: $LOG"
echo "Total events: $(wc -l < "$LOG")"
echo "First event : $(head -n 1 "$LOG" | cut -c1-19)"
echo "Last event  : $(tail -n 1 "$LOG" | cut -c1-19)"

section "Events per module"
awk '{print $3}' "$LOG" | tr -d '[]' | sort | uniq -c | sort -rn

section "Events per level"
awk '{print $4}' "$LOG" | sort | uniq -c | sort -rn

section "Critical alerts"
grep " CRITICAL " "$LOG" | cut -c1-160 || echo "none"

section "USB devices blocked on arrival"
show_matches "NEW USB DEVICE BLOCKED: .* on port" "NEW USB DEVICE BLOCKED: " " on port"

section "USB devices approved"
show_matches "Approved .* - drivers" "Approved " " - drivers"

section "BadUSB keyboards cut off"
show_matches "BADUSB KEYSTROKE INJECTION from '[^']*'" "BADUSB KEYSTROKE INJECTION from "

section "Apps blocked by the firewall"
show_matches "Added to block list: .*" "Added to block list: "
