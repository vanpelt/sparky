// swift-tools-version:5.10
// The prfect app: a menu-bar client of prfectd (../docs/DAEMON.md).
// ./build.sh makes prfect.app, with the prfect binary inside.
import PackageDescription

let package = Package(
    name: "PrfectApp",
    platforms: [.macOS(.v14)],
    targets: [
        .executableTarget(name: "PrfectApp", path: "Sources/PrfectApp"),
    ]
)
