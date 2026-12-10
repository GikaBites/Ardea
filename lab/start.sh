#!/usr/bin/env bash
# Starts the Ardea home SOC lab and prints where to look. Run it from the lab folder: ./start.sh
set -euo pipefail
cd "$(dirname "$0")"

SUDO=""
if ! docker info >/dev/null 2>&1; then
  if sudo -n docker info >/dev/null 2>&1 || sudo docker info >/dev/null 2>&1; then SUDO="sudo"; else
    echo "Docker is not running (or you may not use it). Start Docker and try again."; exit 1; fi
fi

echo "Starting the Ardea lab: Elasticsearch, Kibana, Ollama and Ardea."
echo "The first start downloads about 6 GB (containers and the AI model) and takes 5-15 minutes."
$SUDO docker compose up -d lab-setup

echo
echo "Setting up (rules, read-only keys, the AI model, a month of normal activity, the attacks)..."
$SUDO docker compose logs -f lab-setup 2>/dev/null | sed -n 's/^.*\[lab\] /  /p' &
LOGS=$!
until [ "$($SUDO docker compose ps -a --format '{{.Service}} {{.State}}' | awk '$1=="lab-setup"{print $2}')" = "exited" ]; do
  sleep 5
done
kill $LOGS 2>/dev/null || true
code=$($SUDO docker inspect --format '{{.State.ExitCode}}' "$($SUDO docker compose ps -a -q lab-setup)")
if [ "$code" != "0" ]; then
  echo "Setup failed. See: $SUDO docker compose logs lab-setup"; exit 1
fi
$SUDO docker compose up -d

pass=""
for _ in $(seq 1 30); do
  pass=$($SUDO docker compose logs publisher 2>/dev/null | grep -o 'Temporary password: [^ ]*' | tail -1 | awk '{print $3}') || true
  [ -n "$pass" ] && break
  sleep 2
done

cat <<EOF

The lab is running.

  Ardea:   https://localhost:8443   user admin, password ${pass:-"(see: $SUDO docker compose logs publisher | grep 'Temporary password')"}
           (accept the browser warning: the certificate was made on this computer)
  Kibana:  http://localhost:5601    user elastic, password ${LAB_ELASTIC_PASSWORD:-ardea-lab}

Five simulated alerts are waiting. Ardea investigates them one by one with the local AI model:
about 1 minute each with a GPU, 10-30 minutes each on a CPU. Open an alert in Ardea to see
the verdict, the evidence and every query the model made.

  More attacks:  $SUDO docker compose run --rm attacks
  Stop:          $SUDO docker compose stop
  Delete all:    $SUDO docker compose down -v
EOF
