#!/usr/bin/env bash
# Codespaces lab: starts the lab in the background when you open the codespace (postAttachCommand: a process
# started from postStartCommand is stopped by Codespaces when that command ends), so the editor is usable at once. Progress and errors go to /tmp/ardea-lab-start.log, which the
# terminal shows (show-progress.sh). Safe to run again by hand: bash .devcontainer/lab/start-lab.sh
set -u
LOG=/tmp/ardea-lab-start.log
cd "$(dirname "$0")/../../lab"

if [ -n "$(COMPOSE_FILE=docker-compose.yml:../.devcontainer/lab/lab-port.yml docker compose ps -q --status running publisher 2>/dev/null)" ] \
   && grep -q "LAB READY" "$LOG" 2>/dev/null; then
  echo "The lab is already running."; exit 0
fi
if pgrep -f "lab/start.sh|\./start.sh" >/dev/null 2>&1; then
  echo "The lab is already starting. Progress: tail -f $LOG"; exit 0
fi

run() {
  echo "[$(date +%H:%M:%S)] Waiting for Docker to be ready..."
  for _ in $(seq 1 ${LAB_DOCKER_WAIT:-90}); do docker info >/dev/null 2>&1 && break; sleep 2; done
  if ! docker info >/dev/null 2>&1; then
    echo "LAB FAILED: Docker did not start within 3 minutes. Rebuild the codespace (Ctrl/Cmd+Shift+P, 'Rebuild Container')."
    return 1
  fi
  echo "[$(date +%H:%M:%S)] Docker is ready."
  export COMPOSE_FILE=docker-compose.yml:../.devcontainer/lab/lab-port.yml
  if ./start.sh; then
    echo
    echo "LAB READY. Open the Ports tab: 8080 is Ardea (user admin, password above), 5601 is Kibana (elastic / ardea-lab)."
  else
    echo
    echo "LAB FAILED. Details: cd lab && COMPOSE_FILE=$COMPOSE_FILE docker compose logs --tail 50"
    return 1
  fi
}

: > "$LOG"
setsid nohup bash -c "$(declare -f run); run" >>"$LOG" 2>&1 < /dev/null &
echo "The lab is starting in the background (about 10 minutes on the first start). Progress: tail -f $LOG"
