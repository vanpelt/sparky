// swift-tools-version: 6.2
import PackageDescription

let package = Package(
    name: "Nod",
    platforms: [.macOS(.v26)],
    products: [
        .executable(name: "Nod", targets: ["NodApp"]),
        .executable(name: "nod-probe", targets: ["NodProbe"]),
        .library(name: "NodKit", targets: ["NodKit"]),
    ],
    targets: [
        .target(name: "NodKit"),
        .executableTarget(name: "NodApp", dependencies: ["NodKit"]),
        .executableTarget(name: "NodProbe", dependencies: ["NodKit"]),
    ],
    swiftLanguageModes: [.v5]
)
