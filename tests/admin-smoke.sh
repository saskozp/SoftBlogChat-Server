#!/usr/bin/env bash
# Root-only systemd integration check using a separate temporary unit and disposable state.
set -euo pipefail
umask 077
[[ $EUID -eq 0 && $# -eq 1 ]] || { echo 'Usage: sudo bash admin-smoke.sh /path/to/staged/files' >&2; exit 2; }
base=$(realpath -- "$1")
[[ -f $base/admin.sh && -f $base/app/SoftBlogChat.Relay.dll ]] || exit 2
fixture=$(mktemp -d /var/tmp/softblogchat-admin-smoke.XXXXXXXX)
suffix=${fixture##*.}
unit="softblogchat-admin-smoke-$suffix.service"
unit_file="/run/systemd/system/$unit"
cleanup() {
    result=$?
    trap - EXIT INT TERM
    systemctl stop "$unit" >/dev/null 2>&1 || true
    rm -f -- "$unit_file"
    systemctl daemon-reload
    case "$fixture" in /var/tmp/softblogchat-admin-smoke.*) rm -rf -- "$fixture" ;; *) exit 1 ;; esac
    exit "$result"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
chmod 755 "$fixture"
install -d -m 755 "$fixture/app"
install -d -m 700 -o softblogchat-relay -g softblogchat-relay "$fixture/state"
for file in "$base"/app/SoftBlogChat*.dll "$base"/app/SoftBlogChat*.json; do install -m 644 "$file" "$fixture/app/"; done
sed -e "s|^state=.*|state=$fixture/state|" -e "s|^app=.*|app=$fixture/app/SoftBlogChat.Relay.dll|" -e "s|^unit=.*|unit=$unit|" "$base/admin.sh" > "$fixture/admin.sh"
chmod 755 "$fixture/admin.sh"
dotnet_path=$(command -v dotnet)
openssl rand -base64 32 > "$fixture/initial-password"
openssl rand -base64 32 > "$fixture/next-password"
chown softblogchat-relay:softblogchat-relay "$fixture/initial-password"
port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')
runuser -u softblogchat-relay -- "$dotnet_path" "$fixture/app/SoftBlogChat.Relay.dll" --data "$fixture/state" --init --port "$port" --password-file "$fixture/initial-password" >/dev/null
cat > "$unit_file" <<EOF
[Unit]
Description=Disposable SoftBlogChat admin check
[Service]
User=softblogchat-relay
Group=softblogchat-relay
ExecStart=$dotnet_path $fixture/app/SoftBlogChat.Relay.dll --data $fixture/state
NoNewPrivileges=yes
EOF
systemctl daemon-reload
systemctl start "$unit"
old_pin=$(bash "$fixture/admin.sh" fingerprint)
bash "$fixture/admin.sh" password --password-file "$fixture/next-password"
[[ $(bash "$fixture/admin.sh" fingerprint) == "$old_pin" ]]
systemctl is-active --quiet "$unit"
echo 'PASS: root administrative password command restarts isolated service and preserves fingerprint'
bash "$fixture/admin.sh" ban-ip 198.51.100.42
bash "$fixture/admin.sh" bans | grep -Fxq 198.51.100.42
echo 'PASS: ban and list commands persist IP ban through service restart'
bash "$fixture/admin.sh" unban-ip 198.51.100.42
if bash "$fixture/admin.sh" bans | grep -Fxq 198.51.100.42; then exit 1; fi
echo 'PASS: unban command removes IP from persistent list'
before=$(sha256sum "$fixture/state/config.json")
if bash "$fixture/admin.sh" ban-ip invalid-address >/dev/null 2>&1; then exit 1; fi
[[ $before == "$(sha256sum "$fixture/state/config.json")" ]]
systemctl is-active --quiet "$unit"
echo 'PASS: invalid ban restores running state without changing configuration'
bash "$fixture/admin.sh" renew-certificate
[[ $(bash "$fixture/admin.sh" fingerprint) != "$old_pin" ]]
systemctl is-active --quiet "$unit"
echo 'PASS: renewal command switches certificate and successfully restarts isolated service'
if runuser -u softblogchat-relay -- bash "$fixture/admin.sh" bans >/dev/null 2>&1; then exit 1; fi
echo 'PASS: service account cannot invoke root-only administration script'
bash "$fixture/admin.sh" connections
[[ $(stat -c %a "$fixture/state/config.json") == 600 ]]
echo 'PASS: connections command and private configuration permissions'
echo 'ALL ADMIN SCRIPT CHECKS PASSED'
