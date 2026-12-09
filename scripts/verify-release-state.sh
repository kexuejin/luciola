#!/usr/bin/env bash
#
# verify-release-state.sh — read every publication surface and report what is
# actually true about the version in this working tree.
#
# Why this exists: CHANGELOG/README kept claiming versions that no registry
# served, because "I bumped the version" and "the artifact is downloadable" were
# indistinguishable in a report. This script only reads; it never publishes.
#
# The three-way verdict matters more than the happy path (AGENTS.md §6):
#   OK     — reachable, and the artifact is there
#   WARN   — **not verified**: the registry could not be reached, or the surface
#            is known-blocked (see --require-central). Absence here is not
#            evidence of a defect.
#   FAIL   — **verified broken**: the surface answered and the artifact we just
#            published is missing. This is the only thing that exits non-zero.
#
# Usage:
#   scripts/verify-release-state.sh                  # report
#   scripts/verify-release-state.sh --deep           # also download release assets
#                                                    # and checksum-verify Pages payloads
#   scripts/verify-release-state.sh --require-central
#                                                    # a missing Central version is FAIL
#   scripts/verify-release-state.sh --self-test      # offline reverse self-test
#
# Offline/stub mode: set LUCIOLA_VERIFY_STUB_DIR to a directory holding the
# fixture files named below; no network is touched. That is what --self-test
# uses to prove the FAIL path can actually fail.
set -uo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$ROOT"

VERSION=$(awk -F'"' '/^version = /{print $2; exit}' Cargo.toml)
TAG="v$VERSION"
CRATES=(luciola luciola-ip luciola-proto luciola-net luciola-transfer luciola-tunnel luciola-signaling luciola-cli)
NATIVE_LIBS=(libluciola_uniffi.dylib libluciola_uniffi.so luciola_uniffi.dll)
MAVEN_PAGES_URL="${MAVEN_PAGES_URL:-https://kexuejin.github.io/maven-repo}"

# Every payload a consumer resolves, one per published coordinate. Presence is
# proven with HEAD so the two 17 MB cinterop klibs are never downloaded by the
# default run: <version> in maven-metadata.xml is a promise, the file is the
# artifact, and only the second one can be built against.
PAGES_ARTIFACTS=(
  "io/github/kexuejin/luciola/$VERSION/luciola-$VERSION.module"
  "io/github/kexuejin/luciola-android/$VERSION/luciola-android-$VERSION.aar"
  "io/github/kexuejin/luciola-jvm/$VERSION/luciola-jvm-$VERSION.jar"
  "io/github/kexuejin/luciola-iosarm64/$VERSION/luciola-iosarm64-$VERSION.klib"
  "io/github/kexuejin/luciola-iosarm64/$VERSION/luciola-iosarm64-$VERSION-cinterop-luciola_uniffi.klib"
  "io/github/kexuejin/luciola-iossimulatorarm64/$VERSION/luciola-iossimulatorarm64-$VERSION.klib"
)
# Small payloads only; --deep compares each one against its .sha256 sidecar.
PAGES_DEEP_ARTIFACTS=(
  "io/github/kexuejin/luciola/$VERSION/luciola-$VERSION.module"
  "io/github/kexuejin/luciola-android/$VERSION/luciola-android-$VERSION.aar"
  "io/github/kexuejin/luciola-jvm/$VERSION/luciola-jvm-$VERSION.jar"
  "io/github/kexuejin/luciola-iosarm64/$VERSION/luciola-iosarm64-$VERSION.klib"
  "io/github/kexuejin/luciola-iossimulatorarm64/$VERSION/luciola-iossimulatorarm64-$VERSION.klib"
)

DEEP=0
REQUIRE_CENTRAL=0
SELF_TEST=0
for arg in "$@"; do
  case "$arg" in
    --deep) DEEP=1 ;;
    --require-central) REQUIRE_CENTRAL=1 ;;
    --self-test) SELF_TEST=1 ;;
    -h|--help) sed -n '2,26p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown argument: $arg" >&2; exit 2 ;;
  esac
done

STUB_DIR=${LUCIOLA_VERIFY_STUB_DIR:-}
FAILED=0
WARNED=0

ok()   { printf '  OK    %s\n' "$*"; }
warn() { printf '  WARN  %s\n' "$*"; WARNED=$((WARNED + 1)); }
fail() { printf '  FAIL  %s\n' "$*"; FAILED=$((FAILED + 1)); }
info() { printf '  INFO  %s\n' "$*"; }
head_() { printf '\n== %s ==\n' "$*"; }

# fetch <name> <url> — writes the body to stdout. Exits 7 when the surface is
# unreachable (curl transport error, or 5xx), 8 for a 404, 0 otherwise. In stub
# mode <name> is a file inside $STUB_DIR; a missing file means "unreachable".
fetch() {
  local name=$1 url=$2
  if [ -n "$STUB_DIR" ]; then
    if [ -f "$STUB_DIR/$name" ]; then cat "$STUB_DIR/$name"; return 0; fi
    if [ -f "$STUB_DIR/$name.missing" ]; then return 8; fi
    return 7
  fi
  local body code
  body=$(curl -sS --max-time 20 -H 'User-Agent: luciola-verify-release-state' -w '\n%{http_code}' "$url" 2>/dev/null) || return 7
  code=$(printf '%s' "$body" | tail -n1)
  printf '%s' "$body" | sed '$d'
  case "$code" in
    2??) return 0 ;;
    404) return 8 ;;
    5??|000) return 7 ;;
    *) return 7 ;;
  esac
}

# probe_pages_artifact <relative-path> — HEAD the URL, print "<code> <length>".
# Exit 0 when it is served, 8 when Pages answers 404 (the artifact is missing),
# 7 when the surface is unreachable (WARN — not a defect). Stub mode reads
# $STUB_DIR/pages-artifacts.txt lines of "<path>\t<code>\t<length>"; a path that
# is not listed answers 404 on purpose, so a reverse test can drop one payload.
probe_pages_artifact() {
  local rel=$1 code len hdr line
  if [ -n "$STUB_DIR" ]; then
    [ -f "$STUB_DIR/pages-artifacts.txt" ] || return 7
    line=$(awk -F'\t' -v p="$rel" '$1 == p {print $2 "\t" $3; found = 1; exit} END {if (!found) print "404\t0"}' "$STUB_DIR/pages-artifacts.txt")
    code=${line%%$'\t'*}
    len=${line##*$'\t'}
    case $code in
      2??) printf '%s %s\n' "$code" "$len"; return 0 ;;
      404) printf '404 0\n'; return 8 ;;
      *) return 7 ;;
    esac
  fi
  hdr=$(curl -sSL -I --max-time 20 -H 'User-Agent: luciola-verify-release-state' "$MAVEN_PAGES_URL/$rel" 2>/dev/null) || return 7
  code=$(printf '%s\n' "$hdr" | awk 'NR == 1 {print $2}')
  len=$(printf '%s\n' "$hdr" | tr -d '\r' | awk -F': ' 'tolower($1) == "content-length" {print $2; exit}')
  case $code in
    2??) printf '%s %s\n' "$code" "${len:-0}"; return 0 ;;
    404) printf '404 0\n'; return 8 ;;
    *) printf '%s 0\n' "${code:-000}"; return 7 ;;
  esac
}

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | awk '{print $1}'
  else shasum -a 256 "$1" | awk '{print $1}'; fi
}

# The sidecar is the only thing that lets a consumer prove the bytes, so --deep
# really compares them. The two 17 MB cinterop klibs stay presence-only: the
# native payload inside them is the same library scripts/publish-maven-pages.sh
# already compares byte-for-byte against the AAR it just published.
pages_deep_checksums() {
  local rel tmp name want got
  tmp=$(mktemp -d)
  for rel in "${PAGES_DEEP_ARTIFACTS[@]}"; do
    name=$(basename "$rel")
    if ! curl -sSfL --max-time 120 -o "$tmp/$name" "$MAVEN_PAGES_URL/$rel" 2>/dev/null; then
      fail "$name could not be downloaded (Pages answered, checksum unverified)"
      continue
    fi
    want=$(curl -sSfL --max-time 20 "$MAVEN_PAGES_URL/$rel.sha256" 2>/dev/null | awk '{print $1}')
    got=$(sha256_file "$tmp/$name")
    if [ -n "$want" ] && [ "$want" = "$got" ]; then
      ok "$name sha256 matches its .sha256 sidecar"
    else
      fail "$name sha256 mismatch (sidecar ${want:-missing}, downloaded ${got:-?})"
    fi
  done
  rm -rf "$tmp"
  info "cinterop klibs proven by presence only (17 MB each); their native payload is the AAR .so check"
}

check_crates_io() {
  head_ "crates.io ($VERSION)"
  local crate body rc
  for crate in "${CRATES[@]}"; do
    body=$(fetch "crates-$crate.json" "https://crates.io/api/v1/crates/$crate"); rc=$?
    case $rc in
      0)
        if printf '%s' "$body" | grep -q "\"num\":\"$VERSION\""; then
          ok "$crate $VERSION"
        else
          fail "$crate does not list $VERSION (registry answered)"
        fi ;;
      8) fail "$crate: crate not found (registry answered 404)" ;;
      *) warn "$crate: registry unreachable — NOT VERIFIED (not a defect)" ;;
    esac
  done
}

check_maven_central() {
  head_ "Maven Central (io.github.kexuejin)"
  local body rc
  body=$(fetch "central-metadata.xml" "https://repo1.maven.org/maven2/io/github/kexuejin/luciola/maven-metadata.xml"); rc=$?
  case $rc in
    0)
      local release
      release=$(printf '%s' "$body" | grep -o '<release>[^<]*' | sed 's/<release>//')
      if [ "$release" = "$VERSION" ]; then
        ok "release = $release"
      elif [ "$REQUIRE_CENTRAL" = "1" ]; then
        fail "release = ${release:-?}, expected $VERSION (registry answered)"
      else
        warn "release = ${release:-?}, not $VERSION — Central publication is gated by the organization's monthly release-size quota"
        info "re-run with --require-central to make this a failure; see CHANGELOG.md 'Release state'"
      fi ;;
    8) fail "maven-metadata.xml not found (registry answered 404)" ;;
    *) warn "repo1 unreachable — NOT VERIFIED (not a defect)" ;;
  esac
}

check_maven_pages() {
  head_ "Maven Pages ($MAVEN_PAGES_URL)"
  local body rc
  body=$(fetch "pages-metadata.xml" "$MAVEN_PAGES_URL/io/github/kexuejin/luciola/maven-metadata.xml"); rc=$?
  case $rc in
    0)
      local release
      release=$(printf '%s' "$body" | grep -o '<release>[^<]*' | sed 's/<release>//')
      if ! printf '%s' "$body" | grep -q "<version>$VERSION</version>"; then
        fail "release = ${release:-?}, missing $VERSION (Maven Pages answered)"
        return
      fi
      ok "version $VERSION present (release = ${release:-?})"
      # Gradle publishes each coordinate in its own request, so a deployment that
      # died halfway leaves <version> listed while a payload 404s — a state no
      # consumer can build from, and one metadata alone reports as OK.
      local rel out code len
      for rel in "${PAGES_ARTIFACTS[@]}"; do
        out=$(probe_pages_artifact "$rel"); rc=$?
        case $rc in
          0)
            code=${out%% *}; len=${out##* }
            if [ "${len:-0}" -gt 0 ] 2>/dev/null; then
              ok "${rel#io/github/kexuejin/} (${len} bytes)"
            else
              fail "${rel#io/github/kexuejin/} served with Content-Length 0 (Pages answered)"
            fi ;;
          8) fail "${rel#io/github/kexuejin/} missing although maven-metadata.xml lists $VERSION (Pages answered 404)" ;;
          *) warn "${rel#io/github/kexuejin/} unreachable — NOT VERIFIED (not a defect)" ;;
        esac
      done
      if [ "$DEEP" = "1" ]; then
        if [ -n "$STUB_DIR" ]; then
          info "Pages checksums not verified in stub mode"
        else
          pages_deep_checksums
        fi
      fi ;;
    8) fail "maven-metadata.xml not found at $MAVEN_PAGES_URL (404)" ;;
    *) warn "Maven Pages unreachable — NOT VERIFIED (not a defect)" ;;
  esac
}

check_maven_local() {
  head_ "mavenLocal (~/.m2)"
  local meta="$HOME/.m2/repository/io/github/kexuejin/luciola/maven-metadata-local.xml"
  if [ ! -f "$meta" ]; then
    info "no local metadata ($meta) — run scripts/publish-maven-local.sh"
    return
  fi
  local release
  release=$(grep -o '<release>[^<]*' "$meta" | sed 's/<release>//')
  if [ "$release" = "$VERSION" ]; then
    ok "release = $release (local dev only; never add mavenLocal() to a consumer)"
  else
    info "release = ${release:-?} (tree is $VERSION) — run scripts/publish-maven-local.sh"
  fi
}

check_npm() {
  head_ "npm (@luciola/core)"
  local rc
  fetch "npm-core.json" "https://registry.npmjs.org/@luciola%2Fcore" >/dev/null; rc=$?
  case $rc in
    8) info "unpublished (404) — by design; build bindings/luciola-node from source" ;;
    0) info "the package now exists on npm — update README/CHANGELOG, they say it does not" ;;
    *) warn "registry.npmjs.org unreachable — NOT VERIFIED" ;;
  esac
}

check_release_assets() {
  head_ "GitHub release $TAG"
  if [ -n "$STUB_DIR" ]; then
    if [ -f "$STUB_DIR/release-assets.txt" ]; then
      grep -qxF -- "$TAG" "$STUB_DIR/release-assets.txt" >/dev/null 2>&1 || true
      CAT_ASSETS=$(cat "$STUB_DIR/release-assets.txt")
    else
      warn "release assets not verified in stub mode"; return
    fi
  else
    if ! command -v gh >/dev/null 2>&1; then
      warn "gh not installed — NOT VERIFIED"; return
    fi
    CAT_ASSETS=$(gh release view "$TAG" --json assets -q '.assets[].name' 2>/dev/null)
    if [ -z "${CAT_ASSETS:-}" ]; then
      warn "release $TAG unreachable or has no assets — NOT VERIFIED (fix with a tag push)"
      return
    fi
  fi
  local name
  for name in "${NATIVE_LIBS[@]}" SHA256SUMS "LuciolaUniFFI-$VERSION.zip"; do
    if printf '%s\n' "$CAT_ASSETS" | grep -qxF -- "$name"; then
      ok "$name"
    else
      fail "$name missing from release $TAG (release answered)"
    fi
  done

  # The manifest is the only thing that lets a consumer prove the bytes. Three
  # lines, one per platform, is the contract the workflow asserts too.
  local manifest
  if [ -n "$STUB_DIR" ]; then
    [ -f "$STUB_DIR/SHA256SUMS" ] && manifest=$(cat "$STUB_DIR/SHA256SUMS") || manifest=""
  else
    manifest=$(gh release download "$TAG" --pattern SHA256SUMS -O - 2>/dev/null)
  fi
  if [ -z "${manifest:-}" ]; then
    warn "SHA256SUMS unreadable — manifest contents NOT VERIFIED"; return
  fi
  local lines platforms
  lines=$(printf '%s\n' "$manifest" | grep -c .)
  platforms=$(printf '%s\n' "$manifest" | cut -f3 | sort -u | tr '\n' ' ')
  if [ "$lines" -eq 3 ] && [ "$platforms" = "linux macos windows " ]; then
    ok "SHA256SUMS: 3 lines, platforms '$platforms'"
  else
    fail "SHA256SUMS has $lines line(s), platforms '${platforms}' (expected 3 / 'linux macos windows ')"
  fi

  if [ "$DEEP" = "1" ] && [ -z "$STUB_DIR" ]; then
    local tmp; tmp=$(mktemp -d)
    for name in "${NATIVE_LIBS[@]}"; do
      if gh release download "$TAG" --pattern "$name" --dir "$tmp" >/dev/null 2>&1; then
        local want got
        # Match on the manifest's path column: the 5th field is
        # `<platform>/<library>`, while the asset itself is attached flat.
        want=$(printf '%s\n' "$manifest" | awk -F'\t' -v n="$name" 'index($5, n) > 0 {print $4; exit}')
        got=$(sha256sum "$tmp/$name" 2>/dev/null | awk '{print $1}')
        [ -z "$got" ] && got=$(shasum -a 256 "$tmp/$name" | awk '{print $1}')
        if [ -n "$want" ] && [ "$want" = "$got" ]; then ok "$name sha256 matches manifest"
        else fail "$name sha256 mismatch (manifest ${want:-?}, downloaded ${got:-?})"; fi
      else
        fail "$name could not be downloaded (release answered)"
      fi
    done
    rm -rf "$tmp"
  fi
}

self_test() {
  tmp=$(mktemp -d)
  # The trap runs after this function returns, when a `local tmp` no longer
  # exists — it has to close over a global, or cleanup dies with
  # "tmp: unbound variable" and masks the real exit status.
  SELFTEST_TMP=$tmp
  trap 'rm -rf "$SELFTEST_TMP"' EXIT
  local stub="$tmp/stub" pass=0 failed=0
  mkdir -p "$stub"

  # Case 1: every surface unreachable. Nothing is published, nothing is proven —
  # the run must WARN and exit 0, never pretend the release is broken.
  ( LUCIOLA_VERIFY_STUB_DIR="$stub" "$0" >"$tmp/1.out" 2>&1 ); local rc1=$?
  if [ "$rc1" -eq 0 ] && grep -q 'WARN' "$tmp/1.out" && ! grep -q 'FAIL' "$tmp/1.out"; then
    echo "  pass  unreachable surfaces => warnings only, exit 0"; pass=$((pass+1))
  else
    echo "  FAIL  unreachable surfaces => exit $rc1 (wanted 0, warnings only)"; failed=$((failed+1))
    sed 's/^/        /' "$tmp/1.out"
  fi

  # Case 2: crates.io answers but does not list this version. That is a real
  # defect and must exit non-zero — this is the direction that protects the
  # release, and the reason the script exists.
  local crate
  for crate in "${CRATES[@]}"; do
    printf '{"versions":[{"num":"0.0.1"}]}\n' >"$stub/crates-$crate.json"
  done
  printf '<metadata><versioning><release>0.0.1</release><versions><version>0.0.1</version></versions></versioning></metadata>\n' >"$stub/central-metadata.xml"
  printf '<metadata><versioning><release>0.0.1</release><versions><version>0.0.1</version></versions></versioning></metadata>\n' >"$stub/pages-metadata.xml"
  ( LUCIOLA_VERIFY_STUB_DIR="$stub" "$0" >"$tmp/2.out" 2>&1 ); local rc2=$?
  if [ "$rc2" -ne 0 ] && grep -q 'FAIL' "$tmp/2.out"; then
    echo "  pass  reachable-but-missing => FAIL, exit $rc2"; pass=$((pass+1))
  else
    echo "  FAIL  reachable-but-missing => exit $rc2 (wanted non-zero)"; failed=$((failed+1))
    sed 's/^/        /' "$tmp/2.out"
  fi

  # Case 3: the same fixture with the version present must pass.
  for crate in "${CRATES[@]}"; do
    printf '{"versions":[{"num":"%s"}]}\n' "$VERSION" >"$stub/crates-$crate.json"
  done
  printf '<metadata><versioning><release>%s</release><versions><version>%s</version></versions></versioning></metadata>\n' "$VERSION" "$VERSION" >"$stub/central-metadata.xml"
  printf '<metadata><versioning><release>%s</release><versions><version>%s</version></versions></versioning></metadata>\n' "$VERSION" "$VERSION" >"$stub/pages-metadata.xml"
  for rel in "${PAGES_ARTIFACTS[@]}"; do printf '%s\t200\t1024\n' "$rel"; done >"$stub/pages-artifacts.txt"
  ( LUCIOLA_VERIFY_STUB_DIR="$stub" "$0" >"$tmp/3.out" 2>&1 ); local rc3=$?
  if [ "$rc3" -eq 0 ] && ! grep -q 'FAIL' "$tmp/3.out"; then
    echo "  pass  version present => exit 0"; pass=$((pass+1))
  else
    echo "  FAIL  version present => exit $rc3 (wanted 0)"; failed=$((failed+1))
    sed 's/^/        /' "$tmp/3.out"
  fi

  # Case 4: crates.io present, Maven Pages reachable-but-missing must FAIL.
  printf '<metadata><versioning><release>0.0.1</release><versions><version>0.0.1</version></versions></versioning></metadata>\n' >"$stub/pages-metadata.xml"
  ( LUCIOLA_VERIFY_STUB_DIR="$stub" "$0" >"$tmp/4p.out" 2>&1 ); local rc4p=$?
  if [ "$rc4p" -ne 0 ] && grep -q 'missing' "$tmp/4p.out"; then
    echo "  pass  Maven Pages reachable-but-missing => FAIL, exit $rc4p"; pass=$((pass+1))
  else
    echo "  FAIL  Maven Pages reachable-but-missing => exit $rc4p (wanted non-zero)"; failed=$((failed+1))
    sed 's/^/        /' "$tmp/4p.out"
  fi
  printf '<metadata><versioning><release>%s</release><versions><version>%s</version></versions></versioning></metadata>\n' "$VERSION" "$VERSION" >"$stub/pages-metadata.xml"

  # Case 5: a truncated manifest in the release must be caught, not tolerated.
  printf 'v%s\t0.29.4\tmacos\tdeadbeef\tmacos/libluciola_uniffi.dylib\n' "$VERSION" >"$stub/SHA256SUMS"
  printf '%s\n' "${NATIVE_LIBS[@]}" SHA256SUMS "LuciolaUniFFI-$VERSION.zip" >"$stub/release-assets.txt"
  ( LUCIOLA_VERIFY_STUB_DIR="$stub" "$0" >"$tmp/4.out" 2>&1 ); local rc4=$?
  if [ "$rc4" -ne 0 ] && grep -q 'SHA256SUMS has 1 line' "$tmp/4.out"; then
    echo "  pass  one-platform manifest => FAIL, exit $rc4"; pass=$((pass+1))
  else
    echo "  FAIL  one-platform manifest => exit $rc4 (wanted non-zero)"; failed=$((failed+1))
    sed 's/^/        /' "$tmp/4.out"
  fi

  # Case 6: metadata lists the version while the AAR 404s. That is what a Pages
  # deployment interrupted between coordinates looks like, and it used to print OK.
  for rel in "${PAGES_ARTIFACTS[@]}"; do
    case $rel in *.aar) continue ;; esac
    printf '%s\t200\t1024\n' "$rel"
  done >"$stub/pages-artifacts.txt"
  ( LUCIOLA_VERIFY_STUB_DIR="$stub" "$0" >"$tmp/6.out" 2>&1 ); local rc6=$?
  if [ "$rc6" -ne 0 ] && grep -q 'missing although maven-metadata.xml lists' "$tmp/6.out"; then
    echo "  pass  metadata present but AAR 404 => FAIL, exit $rc6"; pass=$((pass+1))
  else
    echo "  FAIL  metadata present but AAR 404 => exit $rc6 (wanted non-zero)"; failed=$((failed+1))
    sed 's/^/        /' "$tmp/6.out"
  fi

  printf '\nself-test: %d passed, %d failed\n' "$pass" "$failed"
  [ "$failed" -eq 0 ]
}

if [ "$SELF_TEST" = "1" ]; then
  echo "== release-state verifier self-test (offline, no network) =="
  self_test
  exit $?
fi

echo "luciola release state — tree version $VERSION, tag $TAG"
[ -n "$STUB_DIR" ] && echo "(stub mode: $STUB_DIR)"

check_crates_io
check_maven_central
check_maven_pages
check_maven_local
check_npm
check_release_assets

printf '\n== summary ==\n'
printf '  %d check(s) failed, %d warning(s)\n' "$FAILED" "$WARNED"
if [ "$FAILED" -gt 0 ]; then
  echo "  state: VERIFIED BROKEN — do not document these versions as installable"
  exit 1
fi
if [ "$WARNED" -gt 0 ]; then
  echo "  state: partially verified — warnings above are 'not checked', not 'ok'"
  exit 0
fi
echo "  state: every listed surface answered and carries $VERSION"
