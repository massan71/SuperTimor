// swift-tools-version:5.10
import PackageDescription

let package = Package(
    name: "supertimor",
    platforms: [.macOS(.v14)],
    targets: [
        // Motore e riga di comando
        .executableTarget(
            name: "supertimor",
            path: "Sources/supertimor",
            linkerSettings: [.linkedFramework("Security")]
        ),
        // App nella barra dei menu: usa il comando supertimor incluso nel bundle
        .executableTarget(
            name: "SuperTimorBar",
            path: "Sources/SuperTimorBar"
        ),
    ]
)
