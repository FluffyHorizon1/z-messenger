#!/usr/bin/env bash
# Builds the engine for the machine you are on (Linux, macOS or Windows
# under MSYS/Git Bash). Needs Go and a C compiler (cgo).
#   app/native/wgnet/build_host.sh [out-dir]
set -euo pipefail
cd "$(dirname "$0")"
out="${1:-out}"
mkdir -p "$out"
case "$(uname -s)" in
  Linux*)  lib=libwgnet.so ;;
  Darwin*) lib=libwgnet.dylib ;;
  MINGW*|MSYS*|CYGWIN*) lib=wgnet.dll ;;
  *) echo "unsupported host" >&2; exit 1 ;;
esac
CGO_ENABLED=1 go build -buildmode=c-shared -trimpath -ldflags="-s -w -buildid=" \
  -o "$out/$lib" ./capi
rm -f "$out/${lib%.*}.h"
echo "$out/$lib"
