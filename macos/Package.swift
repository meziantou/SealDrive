// swift-tools-version: 6.0
// SealDrive for macOS (spec 12). Build the Rust core first: ./build-core.sh
import PackageDescription

// Only the static library is there (build-core.sh): next to Cargo's .dylib, the linker would take the .dylib.
let coreLib = "../target/macos"

let package = Package(
    name: "SealDrive",
    // macOS 15: passkey PRF through AuthenticationServices (spec 12 §1).
    platforms: [.macOS(.v15)],
    products: [
        .library(name: "SealDriveKit", targets: ["SealDriveKit"]),
        .library(name: "SealDriveFileProvider", targets: ["SealDriveFileProvider"]),
        .executable(name: "SealDriveApp", targets: ["SealDriveApp"]),
    ],
    targets: [
        .target(
            name: "CSealDrive",
            linkerSettings: [
                .unsafeFlags(["-L\(coreLib)"]),
                .linkedFramework("Security"),
                .linkedFramework("CoreFoundation"),
                .linkedFramework("SystemConfiguration"),
            ]
        ),
        .target(name: "SealDriveKit", dependencies: ["CSealDrive"]),
        // FileProvider's callback-based API predates strict concurrency checking.
        .target(name: "SealDriveFileProvider", dependencies: ["SealDriveKit"], swiftSettings: [.swiftLanguageMode(.v5)]),
        .executableTarget(name: "SealDriveApp", dependencies: ["SealDriveKit"]),
        .testTarget(name: "SealDriveKitTests", dependencies: ["SealDriveKit"]),
        .testTarget(name: "SealDriveFileProviderTests", dependencies: ["SealDriveFileProvider"], swiftSettings: [.swiftLanguageMode(.v5)]),
    ]
)
