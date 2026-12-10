#!/usr/bin/env bash
# Package LuciolaUniFFI.xcframework as the SwiftPM binary-target archive.
#
# SwiftPM resolves a binaryTarget from a release URL plus a checksum that is the
# sha256 of the archive *bytes*. Nothing in the Rust build produces either, so
# until this script existed the archive was made by hand — and v0.18.0 shipped
# without one at all, which left every Swift consumer pinned to 0.17.1 while the
# committed bindings already called NodeStream APIs that archive does not export.
#
# Archive layout is fixed by history: LuciolaUniFFI.xcframework/ and
# luciola_uniffi.swift at the archive root (no wrapper directory), which is what
# SwiftPM's binaryTarget expects.
#
# Release order (AGENTS.md §9): bump versions -> run this -> put the printed
# checksum into Package.swift -> commit -> tag vX.Y.Z -> push -> upload the zip.
# Re-zipping the same version after publishing changes the checksum and breaks
# every consumer, so the .sha256 sidecar is written next to the archive and the
# upload command in the output includes it.
#
# Usage: scripts/package-swift-xcframework.sh [--check] [--reuse] [--update-package-swift]
#   --check                 Preflight only (tree, toolchain, version homes)
#   --reuse                 Reuse an existing bindings/luciola-swift/LuciolaUniFFI.xcframework
#   --update-package-swift  Rewrite the url/checksum lines in Package.swift
#
# Env:
#   LUCIOLA_ALLOW_DIRTY_PUBLISH=1  Skip the clean-tree refusal
#   LUCIOLA_SWIFT_PKG_OUT          Output directory (default: bindings/luciola-swift)
set -euo pipefail

cd "$(dirname "$0")/.."
ROOT=$(pwd)
SWIFT_DIR="$ROOT/bindings/luciola-swift"
XCFRAMEWORK="$SWIFT_DIR/LuciolaUniFFI.xcframework"
OUT_DIR="${LUCIOLA_SWIFT_PKG_OUT:-$SWIFT_DIR}"

CHECK=0
REUSE=0
UPDATE_PACKAGE=0
for arg in "$@"; do
  case "$arg" in
    --check) CHECK=1 ;;
    --reuse) REUSE=1 ;;
    --update-package-swift) UPDATE_PACKAGE=1 ;;
    -h|--help) sed -n '2,30p' "$0"; exit 0 ;;
    *) echo "unknown argument: $arg" >&2; exit 2 ;;
  esac
done

VERSION=$(python3 - "$ROOT/Cargo.toml" <<'PY'
import re, sys
text = open(sys.argv[1]).read()
m = re.search(r'\[workspace\.package\](.*?)(?:\n\[|\Z)', text, re.S)
if not m:
    sys.exit("Cargo.toml has no [workspace.package] section")
v = re.search(r'^version\s*=\s*"([^"]+)"', m.group(1), re.M)
if not v:
    sys.exit("no version in [workspace.package]")
print(v.group(1))
PY
)
ARCHIVE="LuciolaUniFFI-$VERSION.zip"
ARCHIVE_PATH="$OUT_DIR/$ARCHIVE"

echo "==> [1/5] Preflight (version $VERSION)"
KMP_VERSION=$(grep -E '^\s*version\s*=\s*"' "$ROOT/bindings/luciola-kmp/build.gradle.kts" | head -1 | sed -E 's/.*"([^"]+)".*/\1/')
if [ "$KMP_VERSION" != "$VERSION" ]; then
  echo "VERSION MISMATCH: Cargo.toml $VERSION vs luciola-kmp $KMP_VERSION (AGENTS.md §4)" >&2
  exit 1
fi
echo "    OK: Cargo.toml and luciola-kmp both $VERSION"

if [ -n "$(git status --porcelain)" ] && [ "${LUCIOLA_ALLOW_DIRTY_PUBLISH:-0}" != "1" ]; then
  echo "Working tree is dirty — an archive built from uncommitted sources cannot be" >&2
  echo "traced to a commit. Commit first, or set LUCIOLA_ALLOW_DIRTY_PUBLISH=1." >&2
  git status --short >&2
  exit 1
fi
if ! git rev-parse -q --verify "refs/tags/v$VERSION" >/dev/null; then
  echo "    WARN: tag v$VERSION does not exist yet. That is fine while packaging," >&2
  echo "          but the upload URL will 404 until the tag is pushed." >&2
elif [ "$(git rev-parse "v$VERSION^{commit}")" != "$(git rev-parse HEAD)" ]; then
  echo "    WARN: HEAD is not v$VERSION — the archive will not match the tag." >&2
fi
if [ "$CHECK" = "1" ]; then
  echo "check-only: nothing built, nothing written"
  exit 0
fi

echo "==> [2/5] Building the xcframework"
if [ "$REUSE" = "1" ]; then
  [ -d "$XCFRAMEWORK" ] || { echo "--reuse needs $XCFRAMEWORK" >&2; exit 1; }
  echo "    reusing $XCFRAMEWORK"
else
  "$SWIFT_DIR/build-xcframework.sh"
fi
for slice in ios-arm64 ios-arm64-simulator; do
  [ -f "$XCFRAMEWORK/$slice/libluciola_uniffi.a" ] || {
    echo "missing slice $slice in $XCFRAMEWORK" >&2; exit 1; }
done
[ -f "$XCFRAMEWORK/Info.plist" ] || { echo "xcframework has no Info.plist" >&2; exit 1; }

# A slice built for a newer iOS than Package.swift declares is still a valid
# archive — it just warns on every object in a consumer's app and may reference
# APIs that floor lacks. 0.18.1 shipped `minos 26.2` against a declared 15.0
# because the Rust build inherited the SDK version, so read the floor out of the
# binaries and compare it with the manifest.
FLOOR=$(sed -nE 's/.*\.iOS\(\.v([0-9]+)\).*/\1/p' "$ROOT/Package.swift" | head -1)
[ -n "$FLOOR" ] || { echo "cannot read the iOS floor from $ROOT/Package.swift" >&2; exit 1; }
for slice in ios-arm64 ios-arm64-simulator; do
  too_new=$(otool -l "$XCFRAMEWORK/$slice/libluciola_uniffi.a" \
    | awk -v floor="$FLOOR" '/^ +minos /{split($2, v, "."); if (v[1] + 0 > floor + 0) print $2}' \
    | sort -u | tr '\n' ' ')
  if [ -n "$too_new" ]; then
    echo "error: $slice/libluciola_uniffi.a requires iOS ${too_new% }, but Package.swift declares $FLOOR" >&2
    echo "       rebuild with IPHONEOS_DEPLOYMENT_TARGET=$FLOOR.0 (bindings/luciola-swift/build-xcframework.sh)" >&2
    exit 1
  fi
done
[ -f "$SWIFT_DIR/luciola_uniffi.swift" ] || { echo "missing generated Swift bindings" >&2; exit 1; }

echo "==> [3/5] Staging archive contents"
STAGE=$(mktemp -d)
trap 'rm -rf "$STAGE"' EXIT
cp -R "$XCFRAMEWORK" "$STAGE/"
cp "$SWIFT_DIR/luciola_uniffi.swift" "$STAGE/"
# Fixed mtimes make the archive byte-reproducible when the binaries are, so a
# checksum can be recomputed from a clean rebuild instead of being trusted.
find "$STAGE" -exec touch -t 198001010000 {} +

echo "==> [4/5] Creating $ARCHIVE"
mkdir -p "$OUT_DIR"
rm -f "$ARCHIVE_PATH" "$ARCHIVE_PATH.sha256"
(cd "$STAGE" && zip -q -r -X "$ARCHIVE_PATH" LuciolaUniFFI.xcframework luciola_uniffi.swift)
unzip -tq "$ARCHIVE_PATH" >/dev/null || { echo "archive is corrupt: $ARCHIVE_PATH" >&2; exit 1; }
# Capture the listing before matching: under pipefail, `unzip -l | grep -q` reports
# failure whenever grep exits early and unzip takes SIGPIPE (141), which made a
# perfectly good archive look like it had no xcframework inside.
LISTING=$(unzip -l "$ARCHIVE_PATH")
case "$LISTING" in
  *' LuciolaUniFFI.xcframework/Info.plist'*) ;;
  *) echo "archive does not contain LuciolaUniFFI.xcframework at its root" >&2; exit 1 ;;
esac

echo "==> [5/5] Checksum"
if command -v shasum >/dev/null 2>&1; then
  SUM=$(shasum -a 256 "$ARCHIVE_PATH" | awk '{print $1}')
else
  SUM=$(sha256sum "$ARCHIVE_PATH" | awk '{print $1}')
fi
printf '%s\n' "$SUM" >"$ARCHIVE_PATH.sha256"

BYTES=$(wc -c <"$ARCHIVE_PATH" | tr -d ' ')
echo "    OK: $ARCHIVE_PATH ($BYTES bytes, $((BYTES / 1024 / 1024)) MiB)"
echo "    sha256 $SUM"

if [ "$UPDATE_PACKAGE" = "1" ]; then
  PACKAGE="$ROOT/Package.swift"
  python3 - "$PACKAGE" "$VERSION" "$SUM" <<'PY'
import re, sys
path, version, checksum = sys.argv[1], sys.argv[2], sys.argv[3]
text = open(path).read()
url = f"https://github.com/kexuejin/luciola/releases/download/v{version}/LuciolaUniFFI-{version}.zip"
text, n_url = re.subn(r'url: "https://github\.com/[^"]*/LuciolaUniFFI-[^"]*\.zip"', f'url: "{url}"', text)
text, n_sum = re.subn(r'checksum: "[0-9a-f]{64}"', f'checksum: "{checksum}"', text)
if n_url != 1 or n_sum != 1:
    sys.exit(f"expected exactly one url and one checksum line, rewrote {n_url} and {n_sum}")
open(path, "w").write(text)
PY
  echo "    OK: Package.swift now points at v$VERSION ($SUM)"
fi

cat <<EOF

Package.swift binaryTarget:
  url: "https://github.com/kexuejin/luciola/releases/download/v$VERSION/$ARCHIVE"
  checksum: "$SUM"

After the tag is pushed:
  gh release upload v$VERSION "$ARCHIVE_PATH" "$ARCHIVE_PATH.sha256"
  ./scripts/verify-release-state.sh --deep
EOF
