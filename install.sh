#!/usr/bin/env bash
# Ardea installer. Run it on the Linux server that will run Ardea:
#
#   curl -fsSL https://raw.githubusercontent.com/GikaBites/Ardea/main/install.sh | bash
#
# or, inside a copy of the repository:  ./install.sh
#
# It checks Docker, downloads Ardea (into ./ardea) if needed, asks four questions, writes .env with a random
# database password, starts everything and prints the address and the first admin password.
# Running it again is safe: an existing .env is kept, and Ardea is only updated and restarted.
# Non-interactive: ARDEA_ADDRESS=ardea.example.com LLM_URL=http://10.0.0.5:11434 LLM_MODEL=qwen3:14b ./install.sh --yes
#
# On a first install it also asks if it may send one anonymous count (the answer is No unless you say yes).
# See send_count below for exactly what is sent. ARDEA_COUNT=yes says yes without asking.
set -euo pipefail

REPO="${ARDEA_REPO:-https://github.com/GikaBites/Ardea.git}"
DIR="${ARDEA_DIR:-ardea}"
YES=0
[ "${1:-}" = "--yes" ] && YES=1
COUNT_URL="${ARDEA_COUNT_URL:-https://count.ardeasecurity.com/v1/install}"
NEW_ENV=0

bold() { printf '\033[1m%s\033[0m\n' "$*"; }
ok() { printf '  \033[32m✓\033[0m %s\n' "$*"; }
warn() { printf '  \033[33m!\033[0m %s\n' "$*"; }
die() { printf '\n\033[31mStopped:\033[0m %s\n' "$*" >&2; exit 1; }
# One anonymous count, only if the person said yes. It sends exactly three things: a random number made
# just for this (so a retry is not counted twice; it is not saved anywhere), the Ardea version and the
# edition. No address, name, IP, alert or setting. It waits at most 5 seconds and never stops the install,
# so a server without internet access simply sends nothing.
send_count() {
    command -v curl >/dev/null 2>&1 || return 0
    local id version edition="community"
    id=$(head -c 8 /dev/urandom | od -An -tx1 | tr -d ' \n')
    version=$(git describe --tags --abbrev=0 2>/dev/null | tr -cd 'A-Za-z0-9._+-' | head -c 40)
    if grep -qE '^ARDEA_LICENSE_KEY=.+' .env 2>/dev/null || [ -s license/ardea.license ]; then edition="paid"; fi
    if curl -fsS --max-time 5 -o /dev/null -X POST -H 'Content-Type: application/json' \
            -d "{\"id\":\"$id\",\"version\":\"${version:-unknown}\",\"edition\":\"$edition\"}" \
            "$COUNT_URL" 2>/dev/null; then
        ok "Anonymous count sent. Thank you."
    else
        ok "The anonymous count could not be sent (no internet?). That is fine: nothing else is tried."
    fi
    return 0
}
ask() {  # ask "Question" "default" -> answer (reads from the terminal, also when piped from curl)
    local q=$1 def=$2 a=""
    if [ "$YES" = 1 ] || ! { true < /dev/tty; } 2>/dev/null; then printf '%s' "$def"; return; fi
    printf '%s [%s]: ' "$q" "$def" > /dev/tty
    read -r a < /dev/tty || true
    printf '%s' "${a:-$def}"
}

bold "Ardea installer"
echo

# ---------------------------------------------------------------- 1. what this server needs
bold "1. Checking this server"
[ "$(uname -s)" = "Linux" ] || die "Ardea runs on Linux. This is $(uname -s)."
SUDO=""
if ! docker info >/dev/null 2>&1; then
    if sudo -n true 2>/dev/null && sudo docker info >/dev/null 2>&1; then SUDO="sudo"
    elif command -v docker >/dev/null 2>&1; then
        sudo docker info >/dev/null 2>&1 && SUDO="sudo" || die "Docker is installed but not running. Start it: sudo systemctl start docker"
    else
        die "Docker is not installed. Install it with: curl -fsSL https://get.docker.com | sh   then run this again."
    fi
fi
ok "Docker is running"
$SUDO docker compose version >/dev/null 2>&1 || die "Docker Compose v2 is missing. Install the docker-compose-plugin package."
ok "Docker Compose $($SUDO docker compose version --short 2>/dev/null)"
command -v git >/dev/null 2>&1 || die "git is missing. Install it (sudo apt install git, or sudo dnf install git)."
mem=$(awk '/MemTotal/ {print int($2/1024/1024)}' /proc/meminfo)
[ "$mem" -ge 4 ] && ok "${mem} GB of memory" || warn "Only ${mem} GB of memory: Ardea itself needs about 4 GB (Ollama is extra)."
free_gb=$(df -Pk . | awk 'NR==2 {print int($4/1024/1024)}')
[ "$free_gb" -ge 10 ] && ok "${free_gb} GB of free disk" || warn "Only ${free_gb} GB of free disk: 10 GB or more is recommended."

# ---------------------------------------------------------------- 2. the code
echo; bold "2. Getting Ardea"
if [ -f docker-compose.yml ] && [ -d worker ] && [ -d publisher ]; then
    ok "Using this folder: $(pwd)"
else
    if [ -d "$DIR/.git" ]; then
        git -C "$DIR" pull --ff-only -q && ok "Updated $DIR"
    else
        git clone -q "$REPO" "$DIR" && ok "Downloaded into $(cd "$DIR" && pwd)"
    fi
    cd "$DIR"
fi

# ---------------------------------------------------------------- 3. settings
echo; bold "3. Settings"
if [ -f .env ]; then
    ok ".env exists: kept as it is"
else
    ip=$(hostname -I 2>/dev/null | awk '{print $1}')
    tz=$(cat /etc/timezone 2>/dev/null || timedatectl show -p Timezone --value 2>/dev/null || echo UTC)
    echo "  Four questions. Press Enter to accept the suggestion in brackets."
    address=${ARDEA_ADDRESS:-$(ask "  Address people type in the browser (name or IP)" "${ip:-localhost}")}
    llm=${LLM_URL:-$(ask "  Where Ollama runs" "http://host.docker.internal:11434")}
    models=""
    probe=${llm/host.docker.internal/localhost}
    if command -v curl >/dev/null 2>&1 && models=$(curl -fsS --max-time 5 "$probe/api/tags" 2>/dev/null \
            | grep -o '"name":"[^"]*"' | cut -d'"' -f4 | tr '\n' ' '); then
        if [ -n "$models" ]; then ok "Ollama answers. Installed models: $models"; else warn "Ollama answers but has no model yet: ollama pull qwen3:14b"; fi
    else
        warn "Ollama does not answer at $probe yet. You can fix this later on the Settings page."
    fi
    def_model=${models%% *}
    model=${LLM_MODEL:-$(ask "  Model to use" "${def_model:-qwen3:14b}")}
    tz=${TZ_NAME:-$(ask "  Time zone" "$tz")}
    pw=$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n' | head -c 40)
    cp .env.example .env
    sed -i "s|^TZ=.*|TZ=$tz|; s|^POSTGRES_PASSWORD=.*|POSTGRES_PASSWORD=$pw|; s|^ARDEA_SITE_ADDRESS=.*|ARDEA_SITE_ADDRESS=$address|" .env
    case "$address" in *[0-9].*[0-9]) sed -i "s|^ARDEA_DEFAULT_SNI=.*|ARDEA_DEFAULT_SNI=$address|" .env ;; esac
    {
        echo
        echo "# Written by install.sh"
        echo "LLM_URL=$llm"
        echo "LLM_MODEL=$model"
    } >> .env
    chmod 600 .env
    ok ".env written (database password generated)"
    NEW_ENV=1

    echo
    echo "  One last question. Can Ardea send one anonymous count, so we know someone installed it?"
    echo "  It sends a random number, the Ardea version and the edition, once. Nothing about you, this"
    echo "  server or your alerts. It is sent only now, never again."
    count=${ARDEA_COUNT:-$(ask "  Send the count? (yes/no)" "no")}
    case "$count" in [Yy]*) count=yes ;; *) count=no ;; esac
    {
        echo "# Anonymous install count (sent once, at install, only if yes)"
        echo "ARDEA_INSTALL_COUNT=$count"
    } >> .env
    [ "$count" = yes ] && ok "The count will be sent once Ardea has started" || ok "No count will be sent"
fi
mkdir -p backups

# ---------------------------------------------------------------- 4. start
echo; bold "4. Starting Ardea (the first start builds the containers: a few minutes)"
$SUDO docker compose up -d --build
echo -n "  Waiting for the web console"
for _ in $(seq 1 90); do
    [ "$($SUDO docker inspect -f '{{.State.Health.Status}}' Ardea_publisher 2>/dev/null)" = "healthy" ] && break
    echo -n "."; sleep 2
done
echo
# The check that matters: can the worker container reach Ollama? (Ollama listens only on 127.0.0.1 by default.)
llm_now=$(grep '^LLM_URL=' .env | tail -1 | cut -d= -f2-)
if [ -n "$llm_now" ] && ! $SUDO docker compose exec -T worker python -c \
        "import sys,urllib.request; urllib.request.urlopen(sys.argv[1].rstrip('/') + '/api/tags', timeout=5)" \
        "$llm_now" >/dev/null 2>&1; then
    warn "Ardea cannot reach Ollama at $llm_now."
    case "$llm_now" in *host.docker.internal*)
        warn "Ollama listens only on 127.0.0.1 by default. Run: sudo systemctl edit ollama   and add:"
        warn "  [Service]"
        warn "  Environment=\"OLLAMA_HOST=0.0.0.0:11434\""
        warn "then: sudo systemctl restart ollama   (allow only this server to reach port 11434)." ;;
    esac
    warn "Alerts wait in the queue until it answers. You can change the address on the Settings page."
fi
pass=$($SUDO docker compose logs publisher 2>/dev/null | grep -o 'Temporary password: [^ ]*' | tail -1 | awk '{print $3}') || pass=""
addr=$(grep '^ARDEA_SITE_ADDRESS=' .env | cut -d= -f2 | cut -d, -f1 | tr -d ' ') || addr=""

# The Update button in the web console needs a small helper on the server (updater.sh explains why).
if [ -d /run/systemd/system ] && [ -d .git ] && [ ! -f /etc/systemd/system/ardea-updater.service ]; then
    echo; bold "5. The Update button"
    echo "  Ardea can update itself when an admin clicks Update in the web console. This needs a small"
    echo "  system service on this server (ardea-updater). It checks GitHub for a new version every 6 hours."
    button=${ARDEA_UPDATER:-$(ask "  Turn it on? (yes/no)" "yes")}
    case "$button" in
        [Yy]*) if [ "$(id -u)" = 0 ]; then ./updater.sh install; else sudo ./updater.sh install; fi \
                   || warn "The Update button is not on. You can turn it on later: sudo ./updater.sh install" ;;
        *) ok "Not now. You can turn it on later: sudo ./updater.sh install" ;;
    esac
fi

if [ "$NEW_ENV" = 1 ] && grep -q '^ARDEA_INSTALL_COUNT=yes' .env; then send_count; fi

echo; bold "Done."
echo "  Open:      https://${addr:-localhost}/"
echo "  Sign in:   admin"
if [ -n "$pass" ]; then
    echo "  Password:  $pass   (one-time: you choose your own on first sign-in)"
else
    echo "  Password:  the one you chose (first install: $SUDO docker compose logs publisher | grep 'Temporary password')"
fi
echo
echo "  Then open Settings → Start here: it shows what is left to set up (your Elastic SIEM and its two keys)."
if [ "$NEW_ENV" = 1 ] && ! grep -qE '^ARDEA_LICENSE_KEY=.+' .env && [ ! -s license/ardea.license ]; then
    echo "  The Pro features are on for the first 30 days, free. After that Ardea is the free Community edition."
fi
echo "  The browser warns about the certificate until you install Ardea's root certificate:"
echo "    $SUDO docker compose cp caddy:/data/caddy/pki/authorities/local/root.crt ./ardea-root-ca.crt"
