// swift-tools-version: 6.0
import PackageDescription

let package = Package(
    name: "DroidFlow",
    platforms: [.macOS(.v14)],
    products: [
        .library(name: "DroidFlowCore", targets: ["DroidFlowCore"]),
        .executable(name: "DroidFlow", targets: ["DroidFlow"]),
        .executable(name: "CallAudioProbe", targets: ["CallAudioProbe"])
    ],
    targets: [
        .target(name: "DroidFlowCore"),
        .executableTarget(name: "DroidFlow", dependencies: ["DroidFlowCore"]),
        .executableTarget(name: "CallAudioProbe"),
        .testTarget(name: "DroidFlowCoreTests", dependencies: ["DroidFlowCore"])
    ],
    swiftLanguageModes: [.v5]
)
