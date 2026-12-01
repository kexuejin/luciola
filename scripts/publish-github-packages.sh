#!/usr/bin/env bash
# Publish luciola (KMP: Android AAR + JVM + iOS klib) to GitHub Packages
# (https://maven.pkg.github.com/kexuejin/luciola).
#
# Use this as the public Maven mirror while Maven Central is quota-blocked.
#
# Credentials (outside the repo):
#   GITHUB_ACTOR=<github-username>
#   GITHUB_TOKEN=<PAT with write:packages or Actions GITHUB_TOKEN>
#
# Flags:
#   --check   Preflight only (clean tree, credentials, native lib presence)
set -euo pipefail
cd "$(dirname "$0")/.."

CHECK_ONLY=0
for arg in "$@"; do
  case "$arg" in
    --check) CHECK_ONLY=1 ;;
    *) echo "Unknown argument: $arg" >&2; exit 2 ;;
  esac
done

if [ "${LUCIOLA_ALLOW_DIRTY_PUBLISH:-0}" != "1" ]; then
  if [ -n "$(git status --porcelain)" ]; then
    echo "Refusing to publish from a dirty working tree (set LUCIOLA_ALLOW_DIRTY_PUBLISH=1 to override)." >&2
    exit 1
  fi
fi

: "${GITHUB_ACTOR:?set GITHUB_ACTOR to your GitHub username}"
: "${GITHUB_TOKEN:?set GITHUB_TOKEN to a token with write:packages}"

ANDROID_SO="bindings/luciola-kmp/src/androidMain/jniLibs/arm64-v8a/libluciola_uniffi.so"
if [ ! -f "$ANDROID_SO" ]; then
  echo "Missing $ANDROID_SO — build Android JNI library first (e.g. scripts/publish-maven-local.sh or cargo ndk)." >&2
  exit 1
fi

if [ "$CHECK_ONLY" = "1" ]; then
  echo "OK: preflight passed (clean tree, credentials set, $ANDROID_SO present)."
  exit 0
fi

echo "==> Publishing KMP publications to GitHub Packages..."
(
  cd examples/android-demo
  ./gradlew :luciola:publishAllPublicationsToGitHubPackagesRepository --no-daemon \
    -PgithubPackagesUser="$GITHUB_ACTOR" \
    -PgithubPackagesToken="$GITHUB_TOKEN"
)
echo "Done. https://github.com/kexuejin/luciola/packages"
