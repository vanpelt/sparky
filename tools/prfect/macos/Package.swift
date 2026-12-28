// swift-tools-version:5.10
// The prfect app: a menu-bar client of prfectd (../docs/DAEMON.md).
// ./build.sh makes prfect.app, with the prfect binary inside.
//
// PrfectVault is the vault on this Mac (../docs/VAULT-APP.md): its own
// module, with no UI or networking, so what touches a key stays small.
import PackageDescription

let package = Package(
    name: "PrfectApp",
    platforms: [.macOS(.v14)],
    targets: [
        .executableTarget(name: "PrfectApp", dependencies: ["PrfectVault"], path: "Sources/PrfectApp"),
        .target(name: "PrfectVault", path: "Sources/PrfectVault"),
        .testTarget(name: "PrfectAppTests", dependencies: ["PrfectApp"]),
        .testTarget(name: "PrfectVaultTests", dependencies: ["PrfectVault"], path: "Tests/PrfectVaultTests"),
    ]
)
