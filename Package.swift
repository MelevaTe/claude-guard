// swift-tools-version: 5.9
import PackageDescription

let package = Package(
    name: "ClaudeGuardCore",
    platforms: [.macOS(.v13)],
    products: [.library(name: "GuardCore", targets: ["GuardCore"])],
    targets: [
        .target(name: "GuardProcessIdentity", path: "Sources/Support", exclude: ["Bridging.h"],
                publicHeadersPath: "."),
        .target(
            name: "GuardCore",
            dependencies: ["GuardProcessIdentity"],
            path: "Sources",
            exclude: [
                "Support",
                "App/ApplicationMain.swift", "App/CountrySettingsView.swift",
                "App/GuardArtwork.swift", "App/GuardController.swift", "App/GuardEmblem.swift",
                "App/GuardNotifications.swift", "App/GuardView.swift", "App/HelperInstaller.swift",
                "Helper/FirewallService.swift", "Helper/HelperMain.swift", "Helper/PowerObserver.swift",
                "Helper/RootNetworkObserver.swift"
            ],
            sources: ["Core", "IPC", "Helper", "App/FirewallClient.swift", "App/HappMonitor.swift", "App/ReleaseCheck.swift"]
        ),
        .testTarget(name: "GuardCoreTests", dependencies: ["GuardCore"], path: "Tests")
    ]
)
