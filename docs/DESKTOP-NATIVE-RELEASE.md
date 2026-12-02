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
TAG=v0.15.0   # or resolve the current one: TAG=$(gh release view --json tagName -q .tagName)
PLATFORM=macos   # linux | windows
case "$PLATFORM" in
  macos)   LIB=libluciola_uniffi.dylib ;;
  linux)   LIB=libluciola_uniffi.so ;;
  windows) LIB=luciola_uniffi.dll ;;
esac
gh release download "$TAG" --pattern "$LIB" --pattern SHA256SUMS --dir native-cache
# verify: the sha256 on the PLATFORM line of SHA256SUMS must equal the file's hash
shasum -a 256 "native-cache/$LIB"
```

Assets are attached **flat** (by basename, e.g. `libluciola_uniffi.dylib` at the
release root), not under a `v<tag>/<platform>/` prefix — that prefix exists only
inside the build artifact, for the merge step. A `--pattern "$TAG/$PLATFORM/*"`
download therefore matches nothing and silently leaves an empty cache; use the
basenames above. The manifest's 5th column (`macos/libluciola_uniffi.dylib`) is
the staging path, not the release asset name.

The teahouse consumer resolves `native-cache/<version>/<platform>/` before
falling back to a local `cargo-target`, and re-verifies the sha256 at build time.
`verify-luciola-native.py` then compares the library's **85 UniFFI checksum
entries** against the published `luciola-jvm` bindings. The sha256 manifest and
the 85-entry UniFFI check are complementary, not interchangeable:

- **sha256** proves the *bytes* are the ones the release published;
- **UniFFI checksum (85/0)** proves the *ABI* matches the bindings version.

Both must pass. A sha256-valid library built for the wrong uniffi version still
crashes at startup.

## Release history

- **`v0.11.0`, `v0.12.0`, `v0.13.0` — no desktop assets.** The pipeline existed
  but never attached anything, and the failure looked like a transport problem
  (`gh release upload` → `HTTP 400: Bad Content-Length`) rather than a collision:
  every matrix runner wrote its manifest to the same path
  (`v<ver>/SHA256SUMS`), so `download-artifact` with `merge-multiple: true`
  collapsed three files onto one and the merge step produced a zero-byte
  manifest. Fixed in `fix(ci): keep each platform's sha256 manifest beside its
  library and fail on an empty merge` (0.13.1), which also moved the manifest to
  `v<ver>/<platform>/SHA256SUMS` and made the merge abort on an empty result, on
  a line count other than three, or on any platform set other than
  `linux macos windows`.
- **`v0.13.1` — assets present.** `libluciola_uniffi.dylib` (8,399,376 B, sha256
  `9e36389ab98feca8a85f81cf54ae71566aaa351543152c0e4e224c4922d8e934`),
  `libluciola_uniffi.so` (10,054,920 B,
  `506d3057bb1bb9e13fb5a9925b991c36cf12ede98f3598865203b6c2541970e6`),
  `luciola_uniffi.dll` (8,403,456 B,
  `b5af05b6e28655c7ad27b2610cf5e62c16e0ade628b7138a4b2c1cb66911c108`) and the
  3-line merged `SHA256SUMS`, alongside `LuciolaUniFFI-0.13.1.zip`. Verified by
  downloading the published files back and re-hashing them against the manifest.
- **`v0.15.0` — current.** Same three assets plus the merged `SHA256SUMS`, read
  back from the release page and re-hashed:
  `libluciola_uniffi.dylib` (8,546,832 B, sha256
  `253bbec13cf3bac933b39ebe39b25e2d7be141d0110533a496870cd064308948`),
  `libluciola_uniffi.so` (10,247,600 B,
  `cde19f073ebe871e0f817372d4b621847f92cee68aac22cb4854311287c63f21`),
  `luciola_uniffi.dll` (8,569,856 B,
  `0315094891ae9e269142cb5470664a4d31397f1f1aede17ca949a9434c5bf21e`) and
  `SHA256SUMS` (344 B, `97f4d533384c6b71d7fd9944aa35feef33758ea5d3405b4cbf55b389742efb09`),
  alongside `LuciolaUniFFI-0.15.0.zip` (34,680,576 B).
