#!/usr/bin/env bash
# Ardea update helper: makes the "Update now" button in the web console work (Settings -> Updates).
#
#   sudo ./updater.sh install      turn the button on (a small system service, ardea-updater)
#   sudo ./updater.sh uninstall    turn it off again
#   ./updater.sh status            is it running?
#
# Why a helper on the server: replacing containers needs full control of Docker, which is the same as being root
# on this server. The web console must never have that. It can only write "an admin asked for an update" in the
# database. This helper sees that and does one fixed thing: get the newest Ardea from the place this copy was
# downloaded from, and restart. Nothing the web console writes is ever run as a command.
#
# An update: back up the database, download, build the new containers, restart, check that everything runs.
# If a step fails, the version from before the update is put back. Your own changes to files are kept.
set -uo pipefail

DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
SELF="$DIR/updater.sh"
SERVICE=ardea-updater
UNIT="/etc/systemd/system/$SERVICE.service"
BRANCH=${ARDEA_UPDATE_BRANCH:-main}
POLL=${ARDEA_UPDATE_POLL:-20}                  # seconds between two looks at the database
CHECK_EVERY=${ARDEA_UPDATE_CHECK_EVERY:-21600}   # seconds between two looks for a new version (6 hours)
HEALTH_WAIT=${ARDEA_UPDATE_HEALTH_WAIT:-240}
SETTLE=${ARDEA_UPDATE_SETTLE:-20}
MIN_FREE_MB=${ARDEA_UPDATE_MIN_FREE_MB:-3072}
LOG=""
RUN_ID=""
OLD=""
STASH=""                 # the admin's own file changes, kept in git's stash until the update has worked
WHY=""

log() { echo "$(date '+%Y-%m-%d %H:%M:%S') updater: $*"; }
dc() { (cd "$DIR" && docker compose "$@") }

# Git runs as the owner of the folder, so files keep their owner and git accepts the folder.
gitc() {
    local owner home
    owner=$(stat -c %U "$DIR")
    if [ "$(id -u)" = 0 ] && [ "$owner" != root ] && [ "$owner" != UNKNOWN ]; then
        home=$(getent passwd "$owner" | cut -d: -f6)
        runuser -u "$owner" -- env HOME="${home:-/}" GIT_TERMINAL_PROMPT=0 \
            git -C "$DIR" -c user.name=ardea -c user.email=ardea@localhost "$@"
    else
        GIT_TERMINAL_PROMPT=0 git -C "$DIR" -c user.name=ardea -c user.email=ardea@localhost "$@"
    fi
}

# db "SQL with :'name'" -v name=value ...   (values are quoted by psql, never pasted into the SQL)
db() {
    local sql=$1; shift
    printf '%s\n' "$sql" | dc exec -T db sh -c \
        'exec psql -X -q -t -A -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" "$@"' sh "$@"
}
db_retry() { local i; for i in 1 2 3 4 5 6 7 8 9 10 11 12; do db "$@" && return 0; sleep 5; done; return 1; }

step() {
    log "$1"
    db "UPDATE update_runs SET step = :'s' WHERE id = :id;" -v s="$1" -v id="$RUN_ID" >/dev/null 2>&1 || true
}
finish() {  # finish ok|failed "sentence for the admin"
    log "$1: $2"
    db_retry "UPDATE update_runs SET status = :'st', detail = :'d', to_commit = :'c', step = NULL, finished_at = NOW()
              WHERE id = :id;" -v st="$1" -v d="$2" -v c="$(gitc rev-parse --short HEAD 2>/dev/null)" -v id="$RUN_ID" \
        >/dev/null 2>&1 || log "could not write the result to the database"
}

# ------------------------------------------------------------------ is there a new version?
check() {
    local error="" behind=0 changes="" out
    if ! out=$(gitc fetch -q origin "+refs/heads/$BRANCH:refs/remotes/origin/$BRANCH" 2>&1); then
        log "check failed: $out"
        error="The download server (GitHub) could not be reached from this server."
    elif ! gitc merge-base --is-ancestor HEAD "origin/$BRANCH"; then
        error="This copy of Ardea has its own commits, so it cannot be updated with the button."
    fi
    behind=$(gitc rev-list --count "HEAD..origin/$BRANCH" 2>/dev/null) || behind=0
    changes=$(gitc log --no-merges --format=%s -n 40 "HEAD..origin/$BRANCH" 2>/dev/null)
    db "INSERT INTO system_health (name, value, updated_at) VALUES ('updater', jsonb_build_object(
            'commit', :'c'::text, 'date', :'d'::text, 'behind', :'b'::int, 'error', NULLIF(:'e', ''),
            'changes', to_jsonb(string_to_array(NULLIF(:'l', ''), chr(10))), 'checked_at', NOW()), NOW())
        ON CONFLICT (name) DO UPDATE SET value = EXCLUDED.value, updated_at = NOW();" \
        -v c="$(gitc rev-parse --short HEAD)" -v d="$(gitc log -1 --format=%cs)" -v b="${behind:-0}" \
        -v e="$error" -v l="$changes" >/dev/null 2>&1
}

# ------------------------------------------------------------------ the update
back_up() {
    local id state i
    [ -n "$(dc ps -q --status running backup 2>/dev/null)" ] || {
        WHY="The backup service is not running, and Ardea never updates without a backup. On the server, run: docker compose up -d"
        return 1; }
    id=$(db "INSERT INTO backup_runs (kind, status, requested_by) VALUES ('manual', 'requested', 'the update')
             RETURNING id;" | head -1)
    [ -n "$id" ] || { WHY="The backup before the update could not be started."; return 1; }
    for ((i = 0; i < 720; i++)); do                    # up to an hour
        state=$(db "SELECT status FROM backup_runs WHERE id = :id;" -v id="$id")
        case "$state" in
            ok) return 0 ;;
            failed) WHY="The backup before the update failed. See Settings, Backups."; return 1 ;;
        esac
        sleep 5
    done
    WHY="The backup before the update took longer than an hour."
    return 1
}

# Put the files back exactly as they were before the update, with the admin's own changes.
files_back() {
    gitc reset -q --hard "$OLD" || return 1
    if [ -n "$STASH" ]; then
        gitc stash apply -q "$STASH" || return 1
        forget_stash
    fi
}
forget_stash() {  # drop our own stash entry, never one the admin made
    [ -n "$STASH" ] && [ "$(gitc rev-parse -q --verify refs/stash)" = "$STASH" ] && gitc stash drop -q
    STASH=""
}

new_files() {
    local out
    OLD=$(gitc rev-parse HEAD) && [ -n "$OLD" ] || { WHY="This folder is not a git copy of Ardea."; return 1; }
    if ! out=$(gitc fetch -q origin "+refs/heads/$BRANCH:refs/remotes/origin/$BRANCH" 2>&1); then
        log "$out"; WHY="The new version could not be downloaded: GitHub could not be reached from this server."; return 1
    fi
    if ! gitc merge-base --is-ancestor HEAD "origin/$BRANCH"; then
        WHY="This copy of Ardea has its own commits, so it cannot be updated with the button."; return 1
    fi
    if [ -n "$(gitc status --porcelain --untracked-files=no)" ]; then
        gitc stash push -q || { WHY="Your own changes to Ardea's files could not be set aside."; return 1; }
        STASH=$(gitc rev-parse -q --verify refs/stash)
    fi
    if ! out=$(gitc merge -q --ff-only "origin/$BRANCH" 2>&1); then
        log "$out"
        WHY="The new files could not be put in place: $(printf '%s' "$out" | tr '\n' ' ' | head -c 300)"
        files_back || WHY="$WHY Your own changes are safe in: git stash list"
        return 1
    fi
    if [ -n "$STASH" ]; then
        if ! out=$(gitc stash apply "$STASH" 2>&1); then
            out=$(gitc diff --name-only --diff-filter=U | paste -sd, | sed 's/,/, /g')
            WHY="You changed files that the new version also changes: ${out:-see the updater log}. Update by hand this time."
            files_back || WHY="$WHY Your own changes are safe in: git stash list"
            return 1
        fi
    fi
}

restarts() { local ids; ids=$(dc ps -q 2>/dev/null); [ -n "$ids" ] && docker inspect -f '{{.RestartCount}}' $ids 2>/dev/null | awk '{n += $1} END {print n + 0}'; }

# Start what was built, and check that it stays up. $1 = services that ran before, $2 = files that changed
start_and_check() {
    local before=$1 changed=$2 svc again="" i now n1 n2
    dc up -d >>"$LOG" 2>&1 || { WHY="The new version did not start."; return 1; }
    # A single file mounted into a container is only read again after a restart.
    grep -qx 'caddy/Caddyfile' <<<"$changed" && again="$again caddy"
    grep -qx 'backup/backup.sh' <<<"$changed" && again="$again backup"
    grep -qx 'worker/playbooks.yaml' <<<"$changed" && again="$again worker worker-tasks"
    grep -qx 'searxng/settings.yml' <<<"$changed" && again="$again searxng"
    grep -qx 'egress-proxy/squid.conf' <<<"$changed" && again="$again egress-proxy"
    for svc in $again; do
        grep -qx "$svc" <<<"$before" && dc restart "$svc" >>"$LOG" 2>&1
    done
    for ((i = 0; i < HEALTH_WAIT; i += 3)); do
        [ "$(docker inspect -f '{{.State.Health.Status}}' "$(dc ps -q publisher)" 2>/dev/null)" = healthy ] && break
        sleep 3
    done
    [ "$i" -lt "$HEALTH_WAIT" ] || { WHY="The web console did not start with the new version."; return 1; }
    n1=$(restarts); sleep "$SETTLE"; n2=$(restarts)
    now=$(dc ps --services --status running 2>/dev/null)
    for svc in $before; do
        grep -qx "$svc" <<<"$now" || { WHY="The service \"$svc\" does not run with the new version."; return 1; }
    done
    [ "$n1" = "$n2" ] || { WHY="A service keeps restarting with the new version."; return 1; }
}

update() {
    local before changed free
    OLD=""; STASH=""; WHY=""
    free=$(df -Pm "$DIR" | awk 'NR==2 {print $4}')
    if [ "${free:-0}" -lt "$MIN_FREE_MB" ]; then
        finish failed "Only $free MB of disk space is free, and an update needs $MIN_FREE_MB MB. Nothing was changed."; return 1
    fi
    before=$(dc ps --services --status running 2>/dev/null)
    db "UPDATE update_runs SET from_commit = :'c' WHERE id = :id;" -v c="$(gitc rev-parse --short HEAD)" -v id="$RUN_ID" >/dev/null 2>&1
    step "1 of 4: making a backup"
    back_up || { finish failed "$WHY Nothing was changed."; return 1; }
    step "2 of 4: downloading the new version"
    new_files || { finish failed "$WHY Nothing was changed."; return 1; }
    changed=$(gitc diff --name-only "$OLD" HEAD; gitc diff --name-only)
    step "3 of 4: building the new version (a few minutes; Ardea keeps working)"
    if ! dc build >"$LOG" 2>&1; then
        tail -n 40 "$LOG"
        files_back && finish failed "The new version could not be built, so the old one keeps running. The reason is in the log: sudo journalctl -u $SERVICE" \
            || finish failed "The new version could not be built and the old files could not be put back. The old version keeps running. See: sudo journalctl -u $SERVICE"
        return 1
    fi
    step "4 of 4: restarting Ardea"
    if start_and_check "$before" "$changed"; then
        forget_stash
        check                                  # first, so the page never offers the version just installed
        finish ok "Ardea was updated and is running."
        return 0
    fi
    tail -n 40 "$LOG"
    local why=$WHY
    step "Going back to the version from before"
    if files_back && dc build >"$LOG" 2>&1 && start_and_check "$before" "$changed"; then
        finish failed "$why The version from before the update is running again. The reason is in the log: sudo journalctl -u $SERVICE"
    else
        tail -n 40 "$LOG"
        finish failed "$why Going back also failed: $WHY Please look at the server: docker compose ps"
    fi
    return 1
}

# ------------------------------------------------------------------ the service
# One look at the database. Prints "id kind" when an admin asked for something.
claim() {
    db "UPDATE system_health SET updated_at = NOW() WHERE name = 'updater';
        UPDATE update_runs SET status = 'failed', finished_at = NOW(),
               detail = 'The update helper was not running at the time, so nothing was done. Try again.'
         WHERE status = 'requested' AND created_at < NOW() - interval '15 minutes';
        UPDATE update_runs SET status = 'running', started_at = NOW(), step = 'Starting'
         WHERE id = (SELECT id FROM update_runs WHERE status = 'requested' ORDER BY id LIMIT 1)
        RETURNING id || ' ' || kind;" 2>/dev/null
}

look() {  # returns 10 after an update that worked: the service then restarts with the new updater.sh
    local got kind
    got=$(claim) || return 1
    [ -n "$got" ] || return 0
    RUN_ID=${got%% *}; kind=${got#* }
    case "$RUN_ID" in ''|*[!0-9]*) return 1 ;; esac
    if [ "$kind" = check ]; then
        check
        finish ok "Checked."
        return 0
    fi
    if update; then return 10; fi
    check
    return 0
}

run() {
    local last=0 now
    LOG=$(mktemp) || exit 1
    trap 'rm -f "$LOG"' EXIT
    exec 9>"/run/$SERVICE.lock" 2>/dev/null && { flock -n 9 || { log "already running"; exit 1; }; }
    log "ready: watching for updates of $DIR"
    until db "UPDATE update_runs SET status = 'failed', step = NULL, finished_at = NOW(),
                     detail = 'The server or the update helper stopped during this update. Press Update now again to finish it.'
              WHERE status = 'running';" >/dev/null 2>&1; do sleep "$POLL"; done
    while true; do
        now=$(date +%s)
        if [ $((now - last)) -ge "$CHECK_EVERY" ]; then check && last=$now; fi
        look
        [ $? = 10 ] && { log "restarting the helper with the new version"; exit 0; }
        sleep "$POLL"
    done
}

need_root() { [ "$(id -u)" = 0 ] || { echo "Run this with sudo: sudo $0 $1"; exit 1; }; }

install_service() {
    need_root install
    command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ] || {
        echo "This server does not use systemd, so the Update button is not available."
        echo "Update by hand: git pull && sudo docker compose up -d --build"; exit 1; }
    command -v git >/dev/null 2>&1 && [ -d "$DIR/.git" ] || { echo "$DIR is not a git copy of Ardea."; exit 1; }
    [ -f "$DIR/.env" ] || { echo "Install Ardea first (./install.sh)."; exit 1; }
    case "$DIR" in *[!A-Za-z0-9/._\ -]*) echo "The folder name $DIR has characters that a system service cannot use."; exit 1 ;; esac
    cat > "$UNIT" <<UNITFILE
[Unit]
Description=Ardea update helper (the Update button in the web console)
After=docker.service network-online.target
Wants=network-online.target

[Service]
ExecStart=/bin/bash "$SELF" run
Environment=HOME=/root
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
UNITFILE
    systemctl daemon-reload && systemctl enable -q "$SERVICE" && systemctl restart "$SERVICE" \
        || { echo "The service could not be started: sudo journalctl -u $SERVICE"; exit 1; }
    echo "The Update button is on: Settings -> Updates in the web console (it can take a minute to show)."
}

uninstall_service() {
    need_root uninstall
    systemctl disable -q --now "$SERVICE" 2>/dev/null
    rm -f "$UNIT"
    systemctl daemon-reload
    db "DELETE FROM system_health WHERE name = 'updater';" >/dev/null 2>&1
    echo "The Update button is off. Update by hand: git pull && sudo docker compose up -d --build"
}

main() {
    case "${1:-}" in
        install) install_service ;;
        uninstall) uninstall_service ;;
        status) systemctl status "$SERVICE" --no-pager ;;
        run) run ;;
        *) sed -n '2,16p' "$SELF" | sed 's/^# \{0,1\}//'; exit 1 ;;
    esac
    exit
}
# Everything above is read before anything runs, so an update may replace this file while it works.
[ "${BASH_SOURCE[0]}" = "$0" ] && main "$@"
