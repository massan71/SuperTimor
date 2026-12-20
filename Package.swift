// swift-tools-version:5.10
import PackageDescription

let package = Package(
    name: "macscan",
    platforms: [.macOS(.v14)],
    targets: [
        // Motore e riga di comando
        .executableTarget(
            name: "macscan",
            path: "Sources/macscan",
            linkerSettings: [.linkedFramework("Security")]
        ),
        // App nella barra dei menu: usa il comando macscan incluso nel bundle
        .executableTarget(
            name: "MacScanBar",
            path: "Sources/MacScanBar"
        ),
    ]
)
