// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "Dailies",
    platforms: [.macOS("27.0")],  // AVVideoLogTransferFunctionKey (Apple Log tagging) is macOS 27+
    products: [
        .executable(name: "Dailies", targets: ["DailiesApp"]),
        .executable(name: "dailies-cli", targets: ["DailiesCLI"]),
        .library(name: "DailiesKit", targets: ["DailiesKit"]),
    ],
    targets: [
        .target(name: "DailiesKit"),
        .executableTarget(name: "DailiesApp", dependencies: ["DailiesKit"]),
        .executableTarget(name: "DailiesCLI", dependencies: ["DailiesKit"]),
    ],
    swiftLanguageModes: [.v5]
)
