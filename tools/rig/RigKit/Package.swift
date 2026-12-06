// swift-tools-version:5.9
import PackageDescription

// Everything here is plain Swift and Foundation, so `swift test` runs on a Mac or on Linux.
// The iOS app (../App) adds CoreBluetooth and the SSH transport on top.
let package = Package(
    name: "RigKit",
    platforms: [.iOS(.v17), .macOS(.v14)],
    products: [.library(name: "RigKit", targets: ["RigKit"])],
    targets: [
        .target(name: "RigKit"),
        .testTarget(name: "RigKitTests", dependencies: ["RigKit"]),
    ]
)
