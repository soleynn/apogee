#!/usr/bin/env bash
# Build tools/game-access/GameAccess.cs into apogee-game-access.exe with wine-mono's C# compiler.
#
# Usage: scripts/build-game-access.sh <proton dir> <output exe>
#
# The compile is deterministic, so two builds with the same Proton's wine-mono give the same bytes,
# and the printed sha256 is what the program row pins. It runs in a throwaway prefix that is deleted
# afterwards. Needs `umu-run` on PATH (on NixOS, run the script under `steam-run`).
set -euo pipefail

proton=${1:?usage: build-game-access.sh <proton dir> <output exe>}
out=${2:?usage: build-game-access.sh <proton dir> <output exe>}
src=$(cd "$(dirname "$0")/.." && pwd)/tools/game-access/GameAccess.cs
[ -f "$proton/proton" ] || { echo "$proton is not a Proton directory" >&2; exit 1; }
[ -e "$out" ] && { echo "$out exists; not overwriting" >&2; exit 1; }

work=$(mktemp -d "${TMPDIR:-/tmp}/game-access.XXXXXX")
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/prefix/drive_c/build"
cp "$src" "$work/prefix/drive_c/build/GameAccess.cs"

WINEPREFIX="$work/prefix" PROTONPATH="$proton" GAMEID=umu-default \
  umu-run 'C:\windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe' \
    /nologo /deterministic /optimize+ /debug- /target:exe /platform:anycpu \
    /out:'C:\build\apogee-game-access.exe' 'C:\build\GameAccess.cs' >"$work/csc.log" 2>&1 || true

built="$work/prefix/drive_c/build/apogee-game-access.exe"
if [ ! -f "$built" ]; then
  grep -E 'error|warning CS' "$work/csc.log" >&2 || tail -20 "$work/csc.log" >&2
  exit 1
fi
cp "$built" "$out"
sha256sum "$out"
