#!/usr/bin/env bash
# Shown in the terminal when you open the codespace: follows the lab's start log until it is ready or fails.
LOG=/tmp/ardea-lab-start.log
echo "Ardea lab: start progress (you can close this terminal; the lab keeps starting)."
grep -q "LAB READY" "$LOG" 2>/dev/null && { grep -E "Ardea:|Kibana:|LAB READY" "$LOG"; exit 0; }
for _ in $(seq 1 30); do [ -f "$LOG" ] && break; sleep 1; done
[ -f "$LOG" ] || { echo "No start log yet. Start the lab by hand: bash .devcontainer/lab/start-lab.sh"; exit 0; }
tail -n +1 -f "$LOG" | while IFS= read -r line; do
  echo "$line"
  case "$line" in LAB\ READY*|LAB\ FAILED*) pkill -P $$ tail 2>/dev/null; break ;; esac
done
