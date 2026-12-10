#!/usr/bin/env bash
# Build LuciolaUniFFI.xcframework from the current crates/ HEAD.
#
# The xcframework is a build artifact (gitignored), so every consumer — an iOS
# product or a demo — needs one command that reproduces it.
# Without this, "the desktop is fixed but iOS still runs the old engine" is
# invisible: the binary simply is not in the repository to diff.
#
# Two details that cost a debugging round:
#   - the module map must be named module.modulemap inside Headers/, otherwise
#     the generated Swift cannot see RustBuffer/ForeignBytes/RustCallStatus;
#   - the simulator slice is aarch64-apple-ios-sim (Apple Silicon), not an x86
#     slice; add -x86_64 variants only if you also need Intel simulators.
set -euo pipefail

cd "$(dirname "$0")/../.."   # repo root
SWIFT_DIR="bindings/luciola-swift"
OUT="$SWIFT_DIR/LuciolaUniFFI.xcframework"
HDRS=$(mktemp -d)
trap 'rm -rf "$HDRS"' EXIT

# Package.swift declares `.iOS(.v15)`; the static library has to be built for that
# same floor. Left to itself the Rust cc wrapper inherits the SDK's version, so a
# machine with the iOS 26.2 SDK produced objects stamped `minos 26.2` — the 0.18.1
# archive did — and every consumer targeting 15.0 links it with "object file was
# built for newer 'iOS-simulator' version" warnings and may call APIs its floor
# lacks. Pin it, and allow an override for a deliberate floor bump.
export IPHONEOS_DEPLOYMENT_TARGET="${IPHONEOS_DEPLOYMENT_TARGET:-15.0}"

echo "==> [1/3] Building luciola-uniffi for ios-arm64 and ios-arm64-simulator (min iOS $IPHONEOS_DEPLOYMENT_TARGET)..."
cargo build --release -p luciola-uniffi --target aarch64-apple-ios
cargo build --release -p luciola-uniffi --target aarch64-apple-ios-sim

# Ask cargo where artifacts land: this workspace overrides CARGO_TARGET_DIR,
# so assuming ./target silently produced "missing libluciola_uniffi.a".
TARGET_DIR=$(cargo metadata --no-deps --format-version 1 \
  | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')
DEV_LIB="$TARGET_DIR/aarch64-apple-ios/release/libluciola_uniffi.a"
SIM_LIB="$TARGET_DIR/aarch64-apple-ios-sim/release/libluciola_uniffi.a"
[ -f "$DEV_LIB" ] || { echo "missing $DEV_LIB" >&2; exit 1; }
[ -f "$SIM_LIB" ] || { echo "missing $SIM_LIB" >&2; exit 1; }

# Trust the object files, not the environment variable: a stale build directory
# or a crate that overrides -mmacosx/mios-version-min can still emit a newer
# floor, and the mismatch only shows up as a linker warning in someone else's app.
# A slice may contain objects stamped with an older floor (a dependency built for
# 14.0 is still linkable at 15.0); what breaks is anything *newer* than the floor.
FLOOR_MAJOR=${IPHONEOS_DEPLOYMENT_TARGET%%.*}
for lib in "$DEV_LIB" "$SIM_LIB"; do
  floors=$(otool -l "$lib" | awk '/^ +minos /{print $2}' | sort -u | tr '\n' ' ')
  floors=${floors% }
  if [ -z "$floors" ]; then
    echo "WARN: no LC_BUILD_VERSION minimum found in $lib; cannot prove the deployment floor" >&2
    continue
  fi
  too_new=$(printf '%s\n' $floors | awk -v floor="$FLOOR_MAJOR" '{split($1, v, "."); if (v[1] + 0 > floor + 0) print $1}' | sort -u | tr '\n' ' ')
  if [ -n "$too_new" ]; then
    echo "error: $lib requires iOS ${too_new% }, but Package.swift declares $IPHONEOS_DEPLOYMENT_TARGET" >&2
    echo "       delete the stale target dir and rebuild with IPHONEOS_DEPLOYMENT_TARGET=$IPHONEOS_DEPLOYMENT_TARGET" >&2
    exit 1
  fi
  echo "    $lib: min iOS $floors (floor $IPHONEOS_DEPLOYMENT_TARGET)"
done

echo "==> [2/3] Assembling headers (module map must be module.modulemap)..."
cp "$SWIFT_DIR/luciola_uniffiFFI.h" "$HDRS/"
cp "$SWIFT_DIR/luciola_uniffiFFI.modulemap" "$HDRS/module.modulemap"

echo "==> [3/3] Creating $OUT ..."
rm -rf "$OUT"
xcodebuild -create-xcframework \
  -library "$DEV_LIB" -headers "$HDRS" \
  -library "$SIM_LIB" -headers "$HDRS" \
  -output "$OUT" >/dev/null

echo "OK: $OUT"
echo "Consumers link it statically (embed: false); regenerate the Swift bindings"
echo "separately when the FFI surface changes (uniffi-bindgen swift)."
