// swift-tools-version: 5.9
import Foundation
import PackageDescription

// Set LUCIOLA_LOCAL_XCFRAMEWORK=1 to link against a locally built
// bindings/luciola-swift/LuciolaUniFFI.xcframework (from
// bindings/luciola-swift/build-xcframework.sh) instead of downloading the
// published GitHub Release archive.
let useLocalBinary = ProcessInfo.processInfo.environment["LUCIOLA_LOCAL_XCFRAMEWORK"] == "1"

let binaryTarget: Target = useLocalBinary
    ? .binaryTarget(
        name: "LuciolaUniFFI",
        path: "bindings/luciola-swift/LuciolaUniFFI.xcframework"
    )
    : .binaryTarget(
        name: "LuciolaUniFFI",
        url: "https://github.com/kexuejin/luciola/releases/download/v0.14.0/LuciolaUniFFI-0.14.0.zip",
        checksum: "34d91224d1235cc895ae060467b2d3a039cc24d81be2025c1f1cc133ab32987e"
    )

let package = Package(
    name: "Luciola",
    platforms: [
        .iOS(.v15),
    ],
    products: [
        .library(
            name: "Luciola",
            targets: ["Luciola"]
        ),
    ],
    targets: [
        binaryTarget,
        .target(
            name: "Luciola",
            dependencies: ["LuciolaUniFFI"],
            path: "bindings/luciola-swift",
            exclude: [
                "build-xcframework.sh",
                "luciola_uniffiFFI.h",
                "luciola_uniffiFFI.modulemap",
            ],
            sources: [
                "luciola_uniffi.swift",
            ],
            linkerSettings: [
                .linkedFramework("SystemConfiguration"),
                .linkedFramework("Security"),
            ]
        ),
    ]
)
