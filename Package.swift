// swift-tools-version:5.9
import PackageDescription

let package = Package(
    name: "SubnetScanner",
    platforms: [.macOS(.v14)],
    targets: [
        .target(name: "ScanCore"),
        .executableTarget(name: "SubnetScanner", dependencies: ["ScanCore"]),
        .executableTarget(name: "subnetscan", dependencies: ["ScanCore"]),
        .testTarget(name: "ScanCoreTests", dependencies: ["ScanCore"]),
    ]
)
