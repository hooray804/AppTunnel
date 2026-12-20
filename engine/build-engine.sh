#!/usr/bin/env bash
# Compiles the AppTunnel Go engine into an iOS arm64 static library:
#   engine/build/libapptunnel_engine.a
set -euo pipefail
cd "$(dirname "$0")"

MIN_IOS="${MIN_IOS:-17.0}"
if [[ -z "${IOS_SDK:-}" ]]; then
  IOS_SDK="$(xcrun --sdk iphoneos --show-sdk-path)"
  CLANG="$(xcrun --sdk iphoneos --find clang)"
else
  CLANG="${CLANG:-clang}"
fi

FLAGS="-target arm64-apple-ios${MIN_IOS} -isysroot ${IOS_SDK} -miphoneos-version-min=${MIN_IOS}"

mkdir -p build
GOOS=ios GOARCH=arm64 CGO_ENABLED=1 \
  CC="${CLANG} ${FLAGS}" \
  CGO_CFLAGS="${FLAGS} -O2" \
  CGO_LDFLAGS="${FLAGS}" \
  go build -trimpath -buildvcs=false -ldflags="-s -w -buildid=" -buildmode=c-archive \
  -o build/libapptunnel_engine.a .

if [[ "$(uname)" == "Darwin" ]]; then
  xcrun ranlib build/libapptunnel_engine.a
elif command -v llvm-ranlib >/dev/null 2>&1; then
  llvm-ranlib build/libapptunnel_engine.a
fi

for sym in ATN_ValidateConfig ATN_StartTunnel ATN_GetStatus ATN_Rebind ATN_ResolveDNS ATN_FreeString \
           ATN_StartAux ATN_AuxPort ATN_RegisterRedirect ATN_LookupRedirect \
           ATN_RegisterMedia ATN_EnsureListeners ATN_SetConnLog ATN_GetConnLog ATN_ClearConnLog; do
  grep -q "${sym}" build/libapptunnel_engine.h || { echo "missing exported symbol: ${sym}" >&2; exit 1; }
done

echo "Built engine/build/libapptunnel_engine.a"
