#!/usr/bin/env bash
set -euo pipefail
export DOTNET_CLI_TELEMETRY_OPTOUT=1
export DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1
umask 077
state=/var/lib/softblogchat-relay
app=/opt/softblogchat-relay/current/SoftBlogChat.Relay.dll
unit=softblogchat-relay.service
account=softblogchat-relay
usage() {
    echo 'Usage: sudo softblogchat-admin password [--password-file FILE]' >&2
    echo '       sudo softblogchat-admin renew-certificate|fingerprint|bans|connections' >&2
    echo '       sudo softblogchat-admin ban-ip|unban-ip IP' >&2
    exit 2
}
[[ $EUID -eq 0 ]] || { echo 'Run with sudo.' >&2; exit 1; }
[[ -f $app && -f $state/config.json ]] || { echo 'Install the SoftBlogChat server first.' >&2; exit 1; }
operation=${1:-}
case "$operation" in
    password) [[ $# -eq 1 || ($# -eq 3 && $2 == --password-file && -f $3) ]] || usage ;;
    renew-certificate|fingerprint|bans|connections) [[ $# -eq 1 ]] || usage ;;
    ban-ip|unban-ip) [[ $# -eq 2 ]] || usage ;;
    *) usage ;;
esac
exec 9>/run/softblogchat-admin.lock
flock -x 9
dotnet_path=$(command -v dotnet)
run() { runuser -u "$account" -- "$dotnet_path" "$app" --data "$state" "$@"; }
case "$operation" in
    fingerprint) run --fingerprint; exit ;;
    bans) run --admin bans; exit ;;
    connections)
        port=$(run --show-port)
        echo 'Established chat TCP connections (Peer Address is the client IP):'
        ss -tn state established "( sport = :$port )"
        exit ;;
esac
temporary_password=''
restart_needed=0
cleanup() {
    result=$?
    trap - EXIT INT TERM
    if ((restart_needed)); then systemctl start "$unit" || result=1; fi
    if [[ -n $temporary_password ]]; then rm -f -- "$temporary_password"; fi
    exit "$result"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
arguments=(--admin "$operation")
if [[ $operation == password ]]; then
    temporary_password=$(mktemp /run/softblogchat-password.XXXXXXXX)
    if [[ $# -eq 3 ]]; then
        cat -- "$3" > "$temporary_password"
    else
        read -r -s -p 'New chat password (12-128 characters): ' password </dev/tty
        printf '\n'
        read -r -s -p 'Repeat password: ' confirmation </dev/tty
        printf '\n'
        [[ $password == "$confirmation" ]] || { echo 'Passwords differ.' >&2; exit 1; }
        printf '%s' "$password" > "$temporary_password"
        unset password confirmation
    fi
    chown "$account:$account" "$temporary_password"
    chmod 600 "$temporary_password"
    arguments+=(--password-file "$temporary_password")
elif [[ $operation == ban-ip || $operation == unban-ip ]]; then
    arguments+=(--ip "$2")
fi
if systemctl is-active --quiet "$unit"; then
    restart_needed=1
    systemctl stop "$unit"
fi
run "${arguments[@]}"
if ((restart_needed)); then
    systemctl start "$unit"
    restart_needed=0
    sleep 1
    systemctl is-active --quiet "$unit" || { echo 'Chat service failed to start. Check journalctl -u softblogchat-relay.' >&2; exit 1; }
    echo 'Chat connections were closed. Allowed clients will reconnect automatically.'
else
    echo 'Chat service was stopped; its previous stopped state was preserved.'
fi
