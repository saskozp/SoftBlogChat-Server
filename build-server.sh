#!/usr/bin/env bash
set -euo pipefail
export DOTNET_CLI_TELEMETRY_OPTOUT=1
export DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
dotnet publish src/SoftBlogChat.Relay/SoftBlogChat.Relay.csproj -c Release -p:UseAppHost=false -o app --nologo
find app -type f -name '*.pdb' -delete
python3 package.py --manifest-only
echo 'Built. Run: sudo bash install.sh'
