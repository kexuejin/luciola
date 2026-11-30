# Desktop native release assets

The JVM/KMP publishes (`publish-maven-local.sh`, `publish-central.sh`) build only
the **Android** `libluciola_uniffi.so` inside the AAR. Desktop hosts (Tauri / JNA /
UniFFI) need `libluciola_uniffi.dylib` (macOS), `.so` (Linux) or `.dll` (Windows)
as a **versioned, downloadable release asset**. Producing one locally with
`cargo build --release -p luciola-uniffi` is an offline workaround, not a release.

## Layout

Assets are attached to the version tag (`v0.11.0`, `v0.11.1`, …):

```
v0.11.0/
  macos/libluciola_uniffi.dylib
  linux/libluciola_uniffi.so
  windows/luciola_uniffi.dll
  SHA256SUMS
```

`SHA256SUMS` is tab-separated, one line per asset:

```
<tag> <uniffi-version> <platform> <sha256> <relative-path>
```

`uniffi-version` is copied from the pinned `uniffi = "=0.29.4"` in
`bindings/luciola-uniffi/Cargo.toml`. A consumer must reject a manifest whose
`uniffi-version` differs from the bindings it is using: the UniFFI metadata
checksums are embedded at bindgen time, so a library built against a different
uniffi release fails at load — often as an opaque `UnsatisfiedLinkError`.

## Building / staging

```bash
./scripts/publish-desktop-native.sh                  # host platform, staged under dist/
./scripts/publish-desktop-native.sh --target aarch64-apple-darwin
```

The script builds `luciola-uniffi`, copies the library into
`dist/desktop-native/v<version>/<platform>/`, writes the manifest line, then
**re-hashes every listed file** and fails on a mismatch. It resolves the cargo
target directory from `cargo metadata` rather than assuming `./target`, because a
shared `[build] target-dir` redirects it on developer machines.

Cross-compiling Linux/Windows from macOS needs linkers that most developers do
not have, so CI uses a **matrix**: each runner builds its own platform and uploads
an Actions artifact; a final job merges the three manifests, verifies every
sha256, and attaches the files to the tag (`.github/workflows/desktop-native-release.yml`).
Upload is also available manually with `LUCIOLA_NATIVE_RELEASE_UPLOAD=1`, but only
when the release tag already exists on the remote — publishing from an unpushed
working copy is forbidden by the repository release checklist.

## Consuming from another repo

Download by tag, then verify:

```bash
TAG=v0.11.0
PLATFORM=macos   # linux | windows
gh release download "$TAG" --pattern "$TAG/$PLATFORM/*" --pattern "$TAG/SHA256SUMS" --dir native-cache
# verify: sha256 in SHA256SUMS must equal the downloaded file's hash
```

The teahouse consumer resolves `native-cache/<version>/<platform>/` before
falling back to a local `cargo-target`, and re-verifies the sha256 at build time.
`verify-luciola-native.py` then compares the library's **85 UniFFI checksum
entries** against the published `luciola-jvm` bindings. The sha256 manifest and
the 85-entry UniFFI check are complementary, not interchangeable:

- **sha256** proves the *bytes* are the ones the release published;
- **UniFFI checksum (85/0)** proves the *ABI* matches the bindings version.

Both must pass. A sha256-valid library built for the wrong uniffi version still
crashes at startup.

## Known gap in 0.11.0

The published `v0.11.0` release contains crates, Maven artifacts and the iOS
xcframework, but **no desktop native library**. This pipeline adds the missing
production path; assets appear on the first version tag pushed after it lands.
Until then, desktop consumers must either use a newer tagged release or stage a
local build as an explicitly-labelled offline fallback.
