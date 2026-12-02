#!/usr/bin/env bash
set -euo pipefail
export DOTNET_CLI_TELEMETRY_OPTOUT=1
export DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
for script in install.sh admin.sh build-server.sh test.sh tests/admin-smoke.sh; do bash -n "$script"; done
dotnet run --project tests/SoftBlogChat.ServerChecks/SoftBlogChat.ServerChecks.csproj -c Release
