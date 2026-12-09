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
        url: "https://github.com/kexuejin/luciola/releases/download/v0.18.1/LuciolaUniFFI-0.18.1.zip",
        checksum: "487ce1a147f5557867b773f4a0df8cba57888d107b708bb37701cbb4d15f5b9e"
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
