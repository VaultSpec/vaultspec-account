// swift-tools-version:5.9
// The VaultSpec account client for the Apple apps: the Rust core (prebuilt, from this repo's releases) and its Swift
// client. Add this repository as a package dependency and pin a version. The release workflow sets the URL and checksum.
import PackageDescription

let package = Package(
    name: "VaultSpecAccount",
    platforms: [.iOS(.v17), .macOS(.v13), .macCatalyst(.v17)],
    products: [.library(name: "VaultSpecAccount", targets: ["VaultSpecAccount"])],
    targets: [
        .binaryTarget(
            name: "VaultSpecAccountFFI",
            url: "https://github.com/VaultSpec/vaultspec-account/releases/download/v0.1.5/VaultSpecAccountFFI.xcframework.zip",
            checksum: "8ca1e952f5b28b98a02285e80ce666fdbb0215aa0230a99cd5a4ee5caff10071"
        ),
        .target(
            name: "VaultSpecAccount",
            dependencies: ["VaultSpecAccountFFI"],
            path: "ffi/swift",
            sources: ["AccountClient.swift", "Generated/vaultspec_account_ffi.swift"]
        ),
    ]
)
