// swift-tools-version:5.9
// The Swift client against a running Cloud with version 2 on: swift run --package-path ffi/swift/LiveCheck LiveCheck http://127.0.0.1:8095
import PackageDescription

let package = Package(
    name: "LiveCheck",
    platforms: [.macOS(.v13)],
    dependencies: [.package(path: "../../dist/apple/VaultSpecAccount")],
    targets: [.executableTarget(name: "LiveCheck", dependencies: [.product(name: "VaultSpecAccount", package: "VaultSpecAccount")])]
)
