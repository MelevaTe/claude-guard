// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "ClaudeGuardCore",
    platforms: [.macOS(.v13)],
    products: [.library(name: "GuardCore", targets: ["GuardCore"])],
    targets: [
        .target(name: "GuardCore", path: "Sources/Core"),
        .testTarget(name: "GuardCoreTests", dependencies: ["GuardCore"], path: "Tests")
    ]
)
