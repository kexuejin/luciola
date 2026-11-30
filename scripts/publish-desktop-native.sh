#!/usr/bin/env bash
# Build and stage luciola's desktop native library for one platform, with a
# versioned layout and a sha256 manifest that downstream consumers verify.
#
# This is the missing half of the release: publish-maven-local.sh / publish-central.sh
# only build the Android .so inside the AAR. Desktop (Tauri / JNA / UniFFI) needs
# libluciola_uniffi.{dylib,so,dll} as a versioned, downloadable release asset.
#
# Local use (one platform, the host target):
#   ./scripts/publish-desktop-native.sh
# CI matrix: each runner calls this with --target; a final job merges the
# manifests and uploads all files as assets on the version tag (see the workflow).
#
# Release discipline (docs/RELEASE.md §9): never upload from an unpushed working
# copy. Upload is opt-in via LUCIOLA_NATIVE_RELEASE_UPLOAD=1 AND an existing
# release tag; the default run only stages and verifies locally.
set -euo pipefail
cd "$(dirname "$0")/.."

TARGET=""
while [ $# -gt 0 ]; do
  case "$1" in
    --target) TARGET="${2:?--target needs a triple}"; shift 2 ;;
    -h|--help) sed -n '2,16p' "$0"; exit 0 ;;
    *) echo "unknown arg: $1" >&2; exit 2 ;;
  esac
done

VERSION=$(awk -F'"' '/^version = /{print $2; exit}' Cargo.toml)
[ -n "$VERSION" ] || { echo "cannot read workspace version" >&2; exit 1; }
# The uniffi metadata checksum is tied to the pinned uniffi release. Keep the
# binding crate version in the manifest so a consumer can reject a mismatched pair.
UNIFFI_VERSION=$(awk -F'"' '/^uniffi = /{print $2; exit}' bindings/luciola-uniffi/Cargo.toml | tr -d '=')
[ -n "$UNIFFI_VERSION" ] || { echo "cannot read uniffi version" >&2; exit 1; }

case "$(uname -s)" in
  Darwin) HOST_PLATFORM="macos" ;;
  Linux)  HOST_PLATFORM="linux" ;;
  MINGW*|MSYS*|CYGWIN*) HOST_PLATFORM="windows" ;;
  *) echo "unsupported host: $(uname -s)" >&2; exit 1 ;;
esac
case "${TARGET:-}" in
  ""|*apple-darwin)   PLATFORM="$HOST_PLATFORM" ;;
  *linux*)            PLATFORM="linux" ;;
  *windows*|*msvc*)   PLATFORM="windows" ;;
  *) echo "cannot map target '$TARGET' to a platform" >&2; exit 1 ;;
esac

DIST="dist/desktop-native/v$VERSION/$PLATFORM"
LIBDIR="$DIST"
mkdir -p "$LIBDIR"

echo "==> version=$VERSION uniffi=$UNIFFI_VERSION platform=$PLATFORM target=${TARGET:-host}"
# No hardcoded personal target dir: honour CARGO_TARGET_DIR / a --target override,
# then let cargo resolve its own target_directory (docs/REPOSITORY rules §5).
if [ -n "$TARGET" ]; then
  cargo build --release -p luciola-uniffi --target "$TARGET"
else
  cargo build --release -p luciola-uniffi
fi

case "$PLATFORM" in
  macos)   SRC="libluciola_uniffi.dylib"; DST="$LIBDIR/libluciola_uniffi.dylib" ;;
  linux)   SRC="libluciola_uniffi.so";    DST="$LIBDIR/libluciola_uniffi.so" ;;
  windows) SRC="luciola_uniffi.dll";      DST="$LIBDIR/luciola_uniffi.dll" ;;
esac
FOUND=""
if [ -n "$TARGET" ]; then
  # cargo prints the resolved target dir; never assume ./target (shared target-dir
  # in ~/.cargo/config.toml redirects it on this machine).
  ROOT=$(cargo metadata --format-version 1 --no-deps 2>/dev/null | python3 -c 'import json,sys;print(json.load(sys.stdin)["target_directory"])')
  FOUND="$ROOT/$TARGET/release/$SRC"
else
  ROOT=$(cargo metadata --format-version 1 --no-deps 2>/dev/null | python3 -c 'import json,sys;print(json.load(sys.stdin)["target_directory"])')
  FOUND="$ROOT/release/$SRC"
fi
[ -f "$FOUND" ] || { echo "expected native library missing: $FOUND" >&2; exit 1; }
cp "$FOUND" "$DST"

if command -v shasum >/dev/null 2>&1; then SUM=$(shasum -a 256 "$DST" | awk '{print $1}')
else SUM=$(sha256sum "$DST" | awk '{print $1}'); fi
[ -n "$SUM" ] || { echo "sha256 failed" >&2; exit 1; }

MANIFEST="dist/desktop-native/v$VERSION/SHA256SUMS"
# One line per released asset. Fields are tab-separated so a consumer can parse
# without guessing column widths: version, uniffi, platform, sha256, relative path.
LINE="v$VERSION	$UNIFFI_VERSION	$PLATFORM	$SUM	$PLATFORM/$(basename "$DST")"
touch "$MANIFEST"
if grep -q $'\t'"$PLATFORM"$'\t' "$MANIFEST"; then
  awk -v p="$PLATFORM" -v line="$LINE" -F'\t' '$3 != p' "$MANIFEST" > "$MANIFEST.tmp"
  printf '%s\n' "$LINE" >> "$MANIFEST.tmp"
  mv "$MANIFEST.tmp" "$MANIFEST"
else
  printf '%s\n' "$LINE" >> "$MANIFEST"
fi

echo "==> staged: $DST"
echo "==> manifest: $MANIFEST"
cat "$MANIFEST"

# Re-verify every line (a stale manifest is worse than no manifest).
while IFS=$'\t' read -r v u p expected rel; do
  [ -n "${expected:-}" ] || continue
  file="dist/desktop-native/v$VERSION/$rel"
  if command -v shasum >/dev/null 2>&1; then actual=$(shasum -a 256 "$file" | awk '{print $1}')
  else actual=$(sha256sum "$file" | awk '{print $1}'); fi
  [ "$actual" = "$expected" ] || { echo "manifest mismatch for $rel" >&2; exit 1; }
done < "$MANIFEST"

if [ "${LUCIOLA_NATIVE_RELEASE_UPLOAD:-0}" = "1" ]; then
  TAG="${LUCIOLA_RELEASE_TAG:-v$VERSION}"
  command -v gh >/dev/null 2>&1 || { echo "gh CLI required for upload" >&2; exit 1; }
  gh release view "$TAG" >/dev/null 2>&1 || { echo "release $TAG must exist first (push then tag)" >&2; exit 1; }
  gh release upload "$TAG" "$DST" "$MANIFEST" --clobber
  echo "==> uploaded to release $TAG"
else
  echo "==> upload skipped (set LUCIOLA_NATIVE_RELEASE_UPLOAD=1 on a pushed tag to publish)"
fi
