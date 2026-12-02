#!/usr/bin/env bash
set -euo pipefail
export DOTNET_CLI_TELEMETRY_OPTOUT=1
export DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1
export LC_ALL=C
export DEBIAN_FRONTEND=noninteractive
export NEEDRESTART_MODE=l
umask 077
base=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
port=45873
password_file=''
while (($#)); do
    case "$1" in
        --port) port=${2:?Missing port}; shift 2 ;;
        --password-file) password_file=${2:?Missing password file}; shift 2 ;;
        *) echo "Usage: sudo bash install.sh [--port 45873] [--password-file /path/to/password]" >&2; exit 1 ;;
    esac
done
[[ $EUID -eq 0 ]] || { echo 'Run this installer with sudo.' >&2; exit 1; }
[[ $port =~ ^[0-9]{4,5}$ ]] && ((port >= 1024 && port <= 65535)) || { echo 'Use a TCP port from 1024 to 65535.' >&2; exit 1; }
. /etc/os-release
[[ $ID == ubuntu && ($VERSION_ID == 22.04 || $VERSION_ID == 24.04) ]] || { echo 'This installer supports Ubuntu 22.04 and 24.04.' >&2; exit 1; }
[[ $(dpkg --print-architecture) == amd64 ]] || { echo 'This release is tested on x86-64 Ubuntu.' >&2; exit 1; }
[[ -f "$base/app/SoftBlogChat.Relay.dll" && -f "$base/admin.sh" && -f "$base/SHA256SUMS" ]] || { echo 'Extract the complete server archive first.' >&2; exit 1; }
(cd "$base" && sha256sum --quiet -c SHA256SUMS)

if ! command -v dotnet >/dev/null || ! dotnet --list-runtimes | grep -q '^Microsoft.NETCore.App 10\.'; then
    apt-get -o APT::Update::Error-Mode=any update
    if ! apt-cache policy dotnet-runtime-10.0 | grep -Eq 'Candidate: [^ (]'; then
        [[ $VERSION_ID == 22.04 ]] || { echo 'Enable the Ubuntu repositories containing dotnet-runtime-10.0.' >&2; exit 1; }
        if dpkg-query -W -f='${Status}\n' 'dotnet-runtime-*' 'aspnetcore-runtime-*' 2>/dev/null | grep -q 'install ok installed'; then
            echo 'Install .NET 10 from the same feed as your existing .NET installation, then run this installer again.' >&2; exit 1
        fi
        apt-get install -y --no-install-recommends software-properties-common ca-certificates
        add-apt-repository -y ppa:dotnet/backports
        apt-get -o APT::Update::Error-Mode=any update
    fi
    apt-get install -y --no-install-recommends dotnet-runtime-10.0
fi
dotnet_path=$(command -v dotnet)
state=/var/lib/softblogchat-relay
install_root=/opt/softblogchat-relay
unit=softblogchat-relay.service
if [[ -f $state/config.json ]]; then
    stored_port=$("$dotnet_path" "$base/app/SoftBlogChat.Relay.dll" --data "$state" --show-port)
    [[ $stored_port == "$port" ]] || { echo "Existing server uses TCP $stored_port. Repeat with --port $stored_port." >&2; exit 1; }
fi
if ! systemctl is-active --quiet "$unit" && ss -H -ltn "sport = :$port" | grep -q .; then
    echo "TCP $port is already in use. Choose another --port." >&2; exit 1
fi
id softblogchat-relay >/dev/null 2>&1 || useradd --system --home-dir "$state" --shell /usr/sbin/nologin softblogchat-relay
install -d -m 755 "$install_root" "$install_root/releases"
install -d -m 700 -o softblogchat-relay -g softblogchat-relay "$state"
release_id=$(sha256sum "$base/SHA256SUMS" | cut -c1-24)
release="$install_root/releases/$release_id"
if [[ ! -d $release ]]; then
    staging=$(mktemp -d "$install_root/releases/.incoming.XXXXXXXX")
    chmod 755 "$staging"
    for file in "$base"/app/*; do [[ -f $file ]] && install -m 644 "$file" "$staging/"; done
    mv -T -- "$staging" "$release"
fi
temporary_password=''
trap 'if [[ -n $temporary_password ]]; then rm -f -- "$temporary_password"; fi' EXIT
if [[ ! -f $state/config.json ]]; then
    if [[ -z $password_file ]]; then
        read -r -s -p 'Create a chat server password (12-128 characters): ' password </dev/tty
        printf '\n'
        read -r -s -p 'Repeat password: ' confirmation </dev/tty
        printf '\n'
        [[ $password == "$confirmation" ]] || { echo 'Passwords differ.' >&2; exit 1; }
        temporary_password=$(mktemp /run/softblogchat-password.XXXXXXXX)
        printf '%s' "$password" > "$temporary_password"
        unset password confirmation
        password_file=$temporary_password
    fi
    "$dotnet_path" "$release/SoftBlogChat.Relay.dll" --data "$state" --init --port "$port" --password-file "$password_file"
    chown -R softblogchat-relay:softblogchat-relay "$state"
    find "$state" -maxdepth 1 -type f -exec chmod 600 {} +
fi
cat > /etc/systemd/system/softblogchat-relay.service <<EOF
[Unit]
Description=SoftBlogChat encrypted relay
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=softblogchat-relay
Group=softblogchat-relay
ExecStart=$dotnet_path $install_root/current/SoftBlogChat.Relay.dll --data $state
WorkingDirectory=$state
Restart=on-failure
RestartSec=3
TimeoutStopSec=15
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ReadWritePaths=$state
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
CapabilityBoundingSet=
UMask=0077
LimitNOFILE=2048
TasksMax=256
MemoryMax=384M
Environment=DOTNET_CLI_TELEMETRY_OPTOUT=1

[Install]
WantedBy=multi-user.target
EOF
previous=$(readlink -f "$install_root/current" || true)
ln -sfn -- "$release" "$install_root/current.new"
mv -Tf -- "$install_root/current.new" "$install_root/current"
install -m 755 -o root -g root "$base/admin.sh" /usr/local/sbin/softblogchat-admin
systemctl daemon-reload
systemctl enable "$unit"
systemctl restart "$unit"
sleep 2
if ! systemctl is-active --quiet "$unit"; then
    if [[ -n $previous && -d $previous ]]; then
        ln -sfn -- "$previous" "$install_root/current.rollback"
        mv -Tf -- "$install_root/current.rollback" "$install_root/current"
        systemctl restart "$unit" || true
    fi
    journalctl -u "$unit" -n 15 --no-pager
    echo 'Server failed to start; previous release restored when available.' >&2
    exit 1
fi
if command -v ufw >/dev/null && LC_ALL=C ufw status | grep -q '^Status: active'; then
    ufw allow "$port/tcp" comment 'SoftBlogChat relay'
fi
echo "SoftBlogChat relay is running. TCP port: $port"
echo 'Certificate fingerprint (copy to every client):'
runuser -u softblogchat-relay -- "$dotnet_path" "$install_root/current/SoftBlogChat.Relay.dll" --data "$state" --fingerprint
echo "Allow TCP $port in any provider firewall. Configuration: $state/config.json"
echo 'Administration: sudo softblogchat-admin password|renew-certificate|fingerprint|ban-ip|unban-ip|bans|connections'
