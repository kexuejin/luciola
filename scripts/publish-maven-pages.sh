#!/usr/bin/env bash
# Publish luciola (KMP: Android AAR + JVM + iOS klib) to the public GitHub Pages
# static Maven repository (https://kexuejin.github.io/maven-repo).
#
# Unlike GitHub Packages (Maven), GitHub Pages serves plain HTTPS static files
# with zero authentication required for consumers or CI. Use this for routine
# releases and whenever Maven Central is gated by its monthly release-size quota.
#
# Environment overrides (all optional; no machine-specific defaults):
#   MAVEN_PAGES_REPO            Git URL to push to (default: https://github.com/kexuejin/maven-repo.git)
#   MAVEN_PAGES_BRANCH          Target branch (default: main)
#   MAVEN_PAGES_URL             Public HTTPS base URL (default: https://kexuejin.github.io/maven-repo)
#   LUCIOLA_ALLOW_DIRTY_PUBLISH Set to 1 to override the clean-tree guard
#   LUCIOLA_USE_ALIYUN_MIRRORS  Set to 1 to enable fallback Aliyun Gradle mirrors
#   LUCIOLA_SKIP_LINT_ANNOTATIONS Set to 1 to skip extractAndroidMainAnnotations
#   LUCIOLA_NO_GRADLE_PROXY     Set to 1 to not forward HTTPS_PROXY to Gradle
#   LUCIOLA_PAGES_WAIT_SECONDS  Seconds to wait for the Pages CDN to serve the new
#                               version after a push (default: 300)
#
# Flags:
#   --check     Preflight only (clean tree, native lib, git config)
#   --dry-run   Clone and publish into the temp checkout, but do not git push
#   --squash    Collapse repo history to a single commit on push (keeps all files,
#               prevents git packfile growth if an existing version is replaced)
set -euo pipefail
cd "$(dirname "$0")/.."

CHECK_ONLY=0
DRY_RUN=0
SQUASH=0
for arg in "$@"; do
  case "$arg" in
    --check) CHECK_ONLY=1 ;;
    --dry-run) DRY_RUN=1 ;;
    --squash) SQUASH=1 ;;
    -h|--help) sed -n '2,23p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "Unknown argument: $arg" >&2; exit 2 ;;
  esac
done

MAVEN_PAGES_REPO="${MAVEN_PAGES_REPO:-https://github.com/kexuejin/maven-repo.git}"
MAVEN_PAGES_BRANCH="${MAVEN_PAGES_BRANCH:-main}"
MAVEN_PAGES_URL="${MAVEN_PAGES_URL:-https://kexuejin.github.io/maven-repo}"
MAVEN_PAGES_URL="${MAVEN_PAGES_URL%/}"
PAGES_WAIT_SECONDS="${LUCIOLA_PAGES_WAIT_SECONDS:-300}"
case "$PAGES_WAIT_SECONDS" in
  ''|*[!0-9]*) echo "LUCIOLA_PAGES_WAIT_SECONDS must be a whole number, got '$PAGES_WAIT_SECONDS'" >&2; exit 2 ;;
esac

# wait_for_pages <version> <seconds> — Pages deploys asynchronously and serves with
# cache-control: max-age=600, so a push is not a publication until the CDN answers.
# Both the metadata line and one real payload must appear: a deployment interrupted
# between coordinates lists the version and 404s the AAR, which is exactly the state
# no consumer can build from. Returns 0 when served, 1 on timeout.
wait_for_pages() {
  local version=$1 wait=$2 meta aar deadline
  meta="$MAVEN_PAGES_URL/io/github/kexuejin/luciola/maven-metadata.xml"
  aar="$MAVEN_PAGES_URL/io/github/kexuejin/luciola-android/$version/luciola-android-$version.aar"
  deadline=$(( $(date +%s) + wait ))
  while :; do
    if curl -fsS --max-time 15 "$meta" 2>/dev/null | grep -q "<version>$version</version>" \
       && curl -fsS -I --max-time 15 "$aar" >/dev/null 2>&1; then
      return 0
    fi
    local remaining
    remaining=$(( deadline - $(date +%s) ))
    if [ "$remaining" -le 0 ]; then
      return 1
    fi
    if [ "$remaining" -gt 10 ]; then
      remaining=10
    fi
    sleep "$remaining"
  done
}

KMP="bindings/luciola-kmp"
SO_DIR="$KMP/src/androidMain/jniLibs/arm64-v8a"
ANDROID_SO="$SO_DIR/libluciola_uniffi.so"
VERSION=$(grep -m1 '^version = ' "$KMP/build.gradle.kts" | sed 's/.*"\(.*\)".*/\1/')

DIRTY=$(git status --porcelain --untracked-files=no)
if [ -n "$DIRTY" ]; then
  echo "Refusing to publish: the working tree has uncommitted changes." >&2
  printf '%s\n' "$DIRTY" | sed 's/^/  /' >&2
  echo "  Commit or stash first, or set LUCIOLA_ALLOW_DIRTY_PUBLISH=1 to override." >&2
  if [ "${LUCIOLA_ALLOW_DIRTY_PUBLISH:-0}" != "1" ]; then
    exit 1
  fi
  echo "  LUCIOLA_ALLOW_DIRTY_PUBLISH=1 — continuing with untraceable sources." >&2
fi
SRC_SHA=$(git rev-parse --short HEAD 2>/dev/null || echo unknown)

if [ ! -f "$ANDROID_SO" ]; then
  echo "Missing $ANDROID_SO — build Android JNI library first (e.g. scripts/publish-maven-local.sh or cargo ndk)." >&2
  exit 1
fi

if [ "$CHECK_ONLY" = "1" ]; then
  echo "Preflight OK: would publish luciola $VERSION (from $SRC_SHA${DIRTY:+ + dirty}) to $MAVEN_PAGES_REPO ($MAVEN_PAGES_BRANCH)"
  echo "  Android JNI: $ANDROID_SO"
  if [ -f "$HOME/.luciola/signing-key.asc" ]; then
    echo "  GPG signing: enabled (~/.luciola/signing-key.asc)"
  else
    echo "  GPG signing: skipped (~/.luciola/signing-key.asc not found)"
  fi
  exit 0
fi

TMP_DIR=$(mktemp -d)
trap 'rm -rf "$TMP_DIR"' EXIT
REPO_DIR="$TMP_DIR/maven-repo"

echo "==> [1/5] Cloning $MAVEN_PAGES_REPO ($MAVEN_PAGES_BRANCH)..."
git clone --depth 1 --branch "$MAVEN_PAGES_BRANCH" "$MAVEN_PAGES_REPO" "$REPO_DIR"

EXTRA_ARGS=(-PmavenPagesDir="$REPO_DIR")
if [ -f "$HOME/.luciola/signing-key.asc" ]; then
  ESC_KEY=$(awk '{printf "%s\\n", $0}' "$HOME/.luciola/signing-key.asc")
  EXTRA_ARGS+=(-PsigningKey="$ESC_KEY" -PsigningPassword="")
  echo "    GPG signing enabled via ~/.luciola/signing-key.asc"
fi
if [ "${LUCIOLA_USE_ALIYUN_MIRRORS:-}" = "1" ]; then
  EXTRA_ARGS+=(-PluciolaUseAliyunMirrors=true)
fi
if [ "${LUCIOLA_SKIP_LINT_ANNOTATIONS:-}" = "1" ]; then
  EXTRA_ARGS+=(-x :luciola:extractAndroidMainAnnotations)
fi
PROXY="${HTTPS_PROXY:-${https_proxy:-}}"
PROXY="${PROXY%/}"
case "$PROXY" in
  http://*)
    if [ -z "${LUCIOLA_NO_GRADLE_PROXY:-}" ]; then
      HOSTPORT="${PROXY#http://}"
      PROXY_HOST="${HOSTPORT%%:*}"
      PROXY_PORT="${HOSTPORT##*:}"
      case "$PROXY_PORT" in
        ''|*[!0-9]*) echo "Ignoring malformed HTTPS_PROXY port: $PROXY" >&2 ;;
        *)
          EXTRA_ARGS+=(-Dhttps.proxyHost="$PROXY_HOST" -Dhttps.proxyPort="$PROXY_PORT"
                       -Dhttp.proxyHost="$PROXY_HOST" -Dhttp.proxyPort="$PROXY_PORT")
          ;;
      esac
    fi
    ;;
esac

echo "==> [2/5] Publishing luciola $VERSION into $REPO_DIR..."
(
  cd examples/android-demo
  ./gradlew :luciola:publishAllPublicationsToMavenPagesRepository \
    --no-daemon -q "${EXTRA_ARGS[@]}"
)

echo "==> [3/5] Verifying published AAR embeds matching native lib..."
AAR="$REPO_DIR/io/github/kexuejin/luciola-android/$VERSION/luciola-android-$VERSION.aar"
if [ ! -f "$AAR" ]; then
  echo "Publish produced no artifact at $AAR" >&2
  exit 1
fi
TMP_SO="$TMP_DIR/aar-libluciola_uniffi.so"
unzip -p "$AAR" jni/arm64-v8a/libluciola_uniffi.so > "$TMP_SO"
if command -v shasum >/dev/null 2>&1; then
  AAR_SHA=$(shasum -a 256 "$TMP_SO" | awk '{print $1}')
  SO_SHA=$(shasum -a 256 "$ANDROID_SO" | awk '{print $1}')
else
  AAR_SHA=$(sha256sum "$TMP_SO" | awk '{print $1}')
  SO_SHA=$(sha256sum "$ANDROID_SO" | awk '{print $1}')
fi
if [ "$AAR_SHA" != "$SO_SHA" ]; then
  echo "AAR .so sha256 mismatch:" >&2
  echo "  aar:     $AAR_SHA" >&2
  echo "  jniLibs: $SO_SHA" >&2
  exit 1
fi
echo "    OK: luciola-android-$VERSION.aar embeds libluciola_uniffi.so (sha256 $SO_SHA)"

touch "$REPO_DIR/.nojekyll"

echo "==> [4/5] Committing and pushing to $MAVEN_PAGES_REPO..."
if [ -z "$(git -C "$REPO_DIR" status --porcelain)" ]; then
  echo "No changes to commit (version $VERSION already matches remote)."
  exit 0
fi

if [ "$DRY_RUN" = "1" ]; then
  echo "DRY RUN: changes staged in $REPO_DIR (not pushing):"
  git -C "$REPO_DIR" status --short | head -n 40
  exit 0
fi

MSG="publish(luciola): $VERSION (from $SRC_SHA${DIRTY:+ dirty})"
if [ "$SQUASH" = "1" ]; then
  git -C "$REPO_DIR" checkout --orphan _squash_tmp
  git -C "$REPO_DIR" add -A
  git -C "$REPO_DIR" commit -q -m "$MSG"
  git -C "$REPO_DIR" branch -M "$MAVEN_PAGES_BRANCH"
  git -C "$REPO_DIR" push --force-with-lease origin "$MAVEN_PAGES_BRANCH"
else
  git -C "$REPO_DIR" add -A
  git -C "$REPO_DIR" commit -q -m "$MSG"
  git -C "$REPO_DIR" push origin "$MAVEN_PAGES_BRANCH"
fi

echo "==> [5/5] Waiting for $MAVEN_PAGES_URL to serve $VERSION (up to ${PAGES_WAIT_SECONDS}s)..."
if wait_for_pages "$VERSION" "$PAGES_WAIT_SECONDS"; then
  echo "    OK: Pages is serving $VERSION"
else
  echo "    WARN: Pages is not serving $VERSION yet after ${PAGES_WAIT_SECONDS}s."
  echo "          The push succeeded — do NOT re-publish. The CDN can lag a deployment"
  echo "          (cache-control: max-age=600); re-run this check later:"
  echo "            ./scripts/verify-release-state.sh"
  echo "          Raise the wait with LUCIOLA_PAGES_WAIT_SECONDS if this recurs."
fi

echo "Done. Confirm the whole channel state:"
echo "  ./scripts/verify-release-state.sh --deep"
