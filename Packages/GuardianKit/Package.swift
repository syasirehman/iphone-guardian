// swift-tools-version: 5.10
import PackageDescription

let package = Package(
    name: "GuardianKit",
    platforms: [
        .iOS(.v17),
        .macOS(.v14)
    ],
    products: [
        .library(name: "GuardianCore", targets: ["GuardianCore"]),
        .library(name: "PerformanceMonitor", targets: ["PerformanceMonitor"]),
        .library(name: "NetworkShield", targets: ["NetworkShield"]),
        .library(name: "IntegrityChecker", targets: ["IntegrityChecker"]),
        .library(name: "PrivacyAudit", targets: ["PrivacyAudit"]),
        .library(name: "GuardianUI", targets: ["GuardianUI"])
    ],
    targets: [
        .target(
            name: "GuardianCore",
            dependencies: []
        ),
        .target(
            name: "PerformanceMonitor",
            dependencies: ["GuardianCore"]
        ),
        .target(
            name: "NetworkShield",
            dependencies: ["GuardianCore"]
        ),
        .target(
            name: "IntegrityChecker",
            dependencies: ["GuardianCore"]
        ),
        .target(
            name: "PrivacyAudit",
            dependencies: ["GuardianCore"]
        ),
        .target(
            name: "GuardianUI",
            dependencies: [
                "GuardianCore",
                "PerformanceMonitor",
                "NetworkShield",
                "IntegrityChecker",
                "PrivacyAudit"
            ]
        ),
        .testTarget(
            name: "GuardianCoreTests",
            dependencies: ["GuardianCore"]
        ),
        .testTarget(
            name: "PerformanceMonitorTests",
            dependencies: ["PerformanceMonitor", "GuardianCore"]
        ),
        .testTarget(
            name: "NetworkShieldTests",
            dependencies: ["NetworkShield", "GuardianCore"]
        ),
        .testTarget(
            name: "IntegrityCheckerTests",
            dependencies: ["IntegrityChecker", "GuardianCore"]
        ),
        .testTarget(
            name: "PrivacyAuditTests",
            dependencies: ["PrivacyAudit", "GuardianCore"]
        )
    ]
)
