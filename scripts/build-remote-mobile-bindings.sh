#!/usr/bin/env bash
# Build and package standalone mobile UniFFI artifacts for `luciola-remote-uniffi`
# (strictly decoupled from core `luciola-uniffi`).
#
# Outputs:
#   bindings/luciola-remote-mobile/android/jniLibs/arm64-v8a/libluciola_remote_uniffi.so
#   bindings/luciola-remote-mobile/android/kotlin/uniffi/luciola_remote_uniffi/...
#   bindings/luciola-remote-mobile/ios/LuciolaRemoteUniFFI.xcframework
#   bindings/luciola-remote-mobile/ios/luciola_remote_uniffi.swift
#
# Usage:
#   scripts/build-remote-mobile-bindings.sh --check
#   scripts/build-remote-mobile-bindings.sh --android [--install-firefly /Volumes/Kapp/source/firefly]
#   scripts/build-remote-mobile-bindings.sh --ios     [--install-firefly /Volumes/Kapp/source/firefly]
#   scripts/build-remote-mobile-bindings.sh --all     [--install-firefly /Volumes/Kapp/source/firefly]
set -euo pipefail
export PATH="/opt/homebrew/bin:/usr/local/bin:$HOME/.cargo/bin:$PATH"

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT_BASE="$ROOT/bindings/luciola-remote-mobile"
DO_CHECK=0
DO_ANDROID=0
DO_IOS=0
FIREFLY_ROOT=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --check) DO_CHECK=1; shift ;;
    --android) DO_ANDROID=1; shift ;;
    --ios) DO_IOS=1; shift ;;
    --all) DO_ANDROID=1; DO_IOS=1; shift ;;
    --install-firefly)
      FIREFLY_ROOT="${2:-}"
      [[ -n "$FIREFLY_ROOT" ]] || { echo "missing path for --install-firefly" >&2; exit 2; }
      shift 2
      ;;
    -h|--help)
      sed -n '2,16p' "$0" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *)
      echo "unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

if [[ "$DO_CHECK" -eq 0 && "$DO_ANDROID" -eq 0 && "$DO_IOS" -eq 0 ]]; then
  DO_CHECK=1
fi

echo "==> [Preflight] Verifying luciola-remote-uniffi isolation"
if grep -q "luciola-remote" "$ROOT/bindings/luciola-uniffi/Cargo.toml"; then
  echo "FAIL: core luciola-uniffi must never depend on luciola-remote*" >&2
  exit 1
fi
[[ -f "$ROOT/bindings/luciola-remote-uniffi/Cargo.toml" ]] || {
  echo "FAIL: missing bindings/luciola-remote-uniffi/Cargo.toml" >&2
  exit 1
}
echo "    OK: bindings/luciola-remote-uniffi is isolated from core luciola-uniffi"

if [[ "$DO_CHECK" -eq 1 ]]; then
  command -v cargo >/dev/null 2>&1 && echo "    cargo: $(cargo --version)" || echo "    WARN: cargo not in PATH"
  command -v cargo-ndk >/dev/null 2>&1 && echo "    cargo-ndk: present" || echo "    INFO: cargo-ndk not installed (needed for --android)"
  command -v xcodebuild >/dev/null 2>&1 && echo "    xcodebuild: $(xcodebuild -version | head -n1)" || echo "    INFO: xcodebuild not present (needed for --ios)"
  exit 0
fi

cd "$ROOT"

resolve_target_dir() {
  if [[ -n "${CARGO_TARGET_DIR:-}" ]]; then
    printf '%s\n' "$CARGO_TARGET_DIR"
    return
  fi
  local meta_dir
  meta_dir="$(cargo metadata --format-version 1 --no-deps 2>/dev/null | sed -n 's/.*"target_directory":"\([^"]*\)".*/\1/p')"
  if [[ -n "$meta_dir" ]]; then
    printf '%s\n' "$meta_dir"
  else
    printf '%s\n' "$ROOT/target"
  fi
}

TARGET_DIR="$(resolve_target_dir)"
HOST_CDYLIB=""

ensure_host_unstripped_cdylib() {
  if [[ -n "$HOST_CDYLIB" && -f "$HOST_CDYLIB" ]]; then
    return
  fi
  echo "==> [Bindgen] Building unstripped host cdylib (release profile strips UNIFFI_META symbols)"
  cargo build -p luciola-remote-uniffi
  for ext in dylib so dll; do
    if [[ -f "$TARGET_DIR/debug/libluciola_remote_uniffi.$ext" ]]; then
      HOST_CDYLIB="$TARGET_DIR/debug/libluciola_remote_uniffi.$ext"
      break
    fi
  done
  [[ -n "$HOST_CDYLIB" && -f "$HOST_CDYLIB" ]] || {
    echo "FAIL: unstripped host cdylib not found under $TARGET_DIR/debug/" >&2
    exit 1
  }
}

if [[ "$DO_ANDROID" -eq 1 ]]; then
  echo "==> [Android] Building arm64-v8a libluciola_remote_uniffi.so + Kotlin bindings"
  command -v cargo-ndk >/dev/null 2>&1 || {
    echo "FAIL: cargo-ndk is required (install via 'cargo install cargo-ndk')" >&2
    exit 2
  }
  ANDROID_OUT="$OUT_BASE/android"
  rm -rf "$ANDROID_OUT/kotlin"
  mkdir -p "$ANDROID_OUT/jniLibs" "$ANDROID_OUT/kotlin"
  cargo ndk -t arm64-v8a -o "$ANDROID_OUT/jniLibs" build -p luciola-remote-uniffi --release
  SO_PATH="$ANDROID_OUT/jniLibs/arm64-v8a/libluciola_remote_uniffi.so"
  [[ -f "$SO_PATH" ]] || { echo "FAIL: missing $SO_PATH" >&2; exit 1; }

  ensure_host_unstripped_cdylib
  cargo run -p luciola-remote-uniffi --bin uniffi-bindgen-remote -- \
    generate --library "$HOST_CDYLIB" --crate luciola_remote_uniffi --language kotlin --out-dir "$ANDROID_OUT/kotlin"
  KT_OUT="$ANDROID_OUT/kotlin/uniffi/luciola_remote_uniffi/luciola_remote_uniffi.kt"
  [[ -f "$KT_OUT" ]] || {
    echo "FAIL: Kotlin binding not generated at $KT_OUT" >&2
    exit 1
  }
  echo "    OK: Android .so + Kotlin bindings staged under $ANDROID_OUT"

  if [[ -n "$FIREFLY_ROOT" ]]; then
    mkdir -p "$FIREFLY_ROOT/apps/android/app/src/main/jniLibs/arm64-v8a"
    cp "$SO_PATH" "$FIREFLY_ROOT/apps/android/app/src/main/jniLibs/arm64-v8a/"
    mkdir -p "$FIREFLY_ROOT/apps/android/app/src/main/java"
    cp -R "$ANDROID_OUT/kotlin/"* "$FIREFLY_ROOT/apps/android/app/src/main/java/"
    echo "    OK: Installed Android remote bindings into $FIREFLY_ROOT/apps/android"
  fi
fi

if [[ "$DO_IOS" -eq 1 ]]; then
  echo "==> [iOS] Building LuciolaRemoteUniFFI.xcframework + Swift bindings"
  command -v xcodebuild >/dev/null 2>&1 || { echo "FAIL: xcodebuild required for --ios" >&2; exit 2; }
  IOS_OUT="$OUT_BASE/ios"
  HEADERS_DIR="$IOS_OUT/headers"
  rm -rf "$IOS_OUT/LuciolaRemoteUniFFI.xcframework" "$IOS_OUT/swift-gen" "$HEADERS_DIR"
  mkdir -p "$IOS_OUT" "$HEADERS_DIR/LuciolaRemoteUniFFI"

  IPHONEOS_DEPLOYMENT_TARGET=15.0 cargo build -p luciola-remote-uniffi --release --target aarch64-apple-ios
  IPHONEOS_DEPLOYMENT_TARGET=15.0 cargo build -p luciola-remote-uniffi --release --target aarch64-apple-ios-sim

  IOS_LIB="$TARGET_DIR/aarch64-apple-ios/release/libluciola_remote_uniffi.a"
  SIM_LIB="$TARGET_DIR/aarch64-apple-ios-sim/release/libluciola_remote_uniffi.a"
  [[ -f "$IOS_LIB" ]] || { echo "FAIL: missing $IOS_LIB" >&2; exit 1; }
  [[ -f "$SIM_LIB" ]] || { echo "FAIL: missing $SIM_LIB" >&2; exit 1; }

  ensure_host_unstripped_cdylib
  cargo run -p luciola-remote-uniffi --bin uniffi-bindgen-remote -- \
    generate --library "$HOST_CDYLIB" --crate luciola_remote_uniffi --language swift --out-dir "$IOS_OUT/swift-gen"
  [[ -f "$IOS_OUT/swift-gen/luciola_remote_uniffi.swift" ]] || {
    echo "FAIL: Swift binding not generated under $IOS_OUT/swift-gen" >&2
    exit 1
  }

  cp "$IOS_OUT/swift-gen/"*.h "$HEADERS_DIR/LuciolaRemoteUniFFI/"
  cp "$IOS_OUT/swift-gen/"*.modulemap "$HEADERS_DIR/LuciolaRemoteUniFFI/module.modulemap"
  cp "$IOS_OUT/swift-gen/luciola_remote_uniffi.swift" "$IOS_OUT/luciola_remote_uniffi.swift"

  xcodebuild -create-xcframework \
    -library "$IOS_LIB" -headers "$HEADERS_DIR" \
    -library "$SIM_LIB" -headers "$HEADERS_DIR" \
    -output "$IOS_OUT/LuciolaRemoteUniFFI.xcframework"
  echo "    OK: iOS XCFramework + Swift bindings staged under $IOS_OUT"

  if [[ -n "$FIREFLY_ROOT" ]]; then
    mkdir -p "$FIREFLY_ROOT/apps/ios/Vendor"
    rm -rf "$FIREFLY_ROOT/apps/ios/Vendor/LuciolaRemoteUniFFI.xcframework" \
      "$FIREFLY_ROOT/apps/ios/Vendor/LuciolaRemoteUniFFIHeaders" \
      "$FIREFLY_ROOT/apps/ios/Vendor/luciola_remote_uniffiFFI.h" \
      "$FIREFLY_ROOT/apps/ios/Vendor/luciola_remote_uniffiFFI.modulemap"
    cp -R "$IOS_OUT/LuciolaRemoteUniFFI.xcframework" "$FIREFLY_ROOT/apps/ios/Vendor/"
    cp "$IOS_OUT/luciola_remote_uniffi.swift" "$FIREFLY_ROOT/apps/ios/Vendor/luciola_remote_uniffi.swift"
    echo "    OK: Installed iOS remote bindings into $FIREFLY_ROOT/apps/ios"
  fi
fi

echo "PASS: luciola-remote-uniffi mobile packaging complete"
