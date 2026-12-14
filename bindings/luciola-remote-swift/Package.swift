// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "LuciolaRemoteKit",
    platforms: [
        .iOS(.v16),
        .macOS(.v13),
    ],
    products: [
        .library(
            name: "LuciolaRemoteKit",
            targets: ["LuciolaRemoteKit"]
        ),
    ],
    targets: [
        .target(
            name: "LuciolaRemoteKit",
            dependencies: []
        ),
        .testTarget(
            name: "LuciolaRemoteKitTests",
            dependencies: ["LuciolaRemoteKit"]
        ),
    ]
)
