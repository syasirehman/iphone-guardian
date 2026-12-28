import Foundation
import GuardianCore

/// Analyzes rolling performance snapshots for sustained CPU spikes, thermal throttling,
/// low storage, and abnormal battery drain.
public struct PerformanceAnomalyDetector: Sendable {
    public struct Thresholds: Sendable {
        public let sustainedCPUThreshold: Double
        public let sustainedCPUCount: Int
        public let highMemoryRatio: Double
        public let lowStorageFreeRatio: Double
        public let rapidBatteryDropPerHour: Double

        public init(
            sustainedCPUThreshold: Double = 0.80,
            sustainedCPUCount: Int = 3,
            highMemoryRatio: Double = 0.88,
            lowStorageFreeRatio: Double = 0.08,
            rapidBatteryDropPerHour: Double = 0.25
        ) {
            self.sustainedCPUThreshold = sustainedCPUThreshold
            self.sustainedCPUCount = sustainedCPUCount
            self.highMemoryRatio = highMemoryRatio
            self.lowStorageFreeRatio = lowStorageFreeRatio
            self.rapidBatteryDropPerHour = rapidBatteryDropPerHour
        }
    }

    public let thresholds: Thresholds

    public init(thresholds: Thresholds = Thresholds()) {
        self.thresholds = thresholds
    }

    public func evaluate(history: [PerformanceSnapshot]) -> [RiskFinding] {
        guard let latest = history.last else { return [] }
        var findings: [RiskFinding] = []

        // 1. Sustained high CPU usage
        let recent = history.suffix(thresholds.sustainedCPUCount)
        if recent.count == thresholds.sustainedCPUCount,
           recent.allSatisfy({ $0.cpuUsage >= thresholds.sustainedCPUThreshold }) {
            let avgCPU = Int((recent.map(\.cpuUsage).reduce(0, +) / Double(recent.count)) * 100)
            findings.append(
                RiskFinding(
                    category: .performance,
                    severity: .medium,
                    title: "Sustained High CPU Load (\(avgCPU)%)",
                    summary: "CPU load has remained unusually high across recent samples, which can indicate a runaway background process or cryptomining/spyware activity.",
                    remediation: [
                        RemediationStep(order: 1, instruction: "Check Battery usage by app to identify unexpected background consumers.", settingsPath: "Settings > Battery"),
                        RemediationStep(order: 2, instruction: "Force-quit suspicious apps and restart your iPhone if high load persists.")
                    ]
                )
            )
        }

        // 2. Thermal throttling
        if latest.thermalLevel == .serious || latest.thermalLevel == .critical {
            findings.append(
                RiskFinding(
                    category: .performance,
                    severity: latest.thermalLevel == .critical ? .high : .medium,
                    title: "Elevated Thermal State (\(latest.thermalLevel.displayName))",
                    summary: "Your iPhone is running hot. Unexplained heat while idle can signal excessive background processing or continuous radio/location usage.",
                    remediation: [
                        RemediationStep(order: 1, instruction: "Close active background apps and review Background App Refresh.", settingsPath: "Settings > General > Background App Refresh")
                    ]
                )
            )
        }

        // 3. High memory pressure
        if latest.memoryUsageRatio >= thresholds.highMemoryRatio {
            let pct = Int(latest.memoryUsageRatio * 100)
            findings.append(
                RiskFinding(
                    category: .performance,
                    severity: .low,
                    title: "High Memory Utilization (\(pct)%)",
                    summary: "Memory usage is approaching device capacity, which may degrade responsiveness.",
                    remediation: [
                        RemediationStep(order: 1, instruction: "Close unused heavy apps or restart the device to reclaim memory.")
                    ]
                )
            )
        }

        // 4. Low available storage
        if latest.storageTotalGB > 0 && (1.0 - latest.storageUsageRatio) <= thresholds.lowStorageFreeRatio {
            let freeGB = max(0, latest.storageTotalGB - latest.storageUsedGB)
            findings.append(
                RiskFinding(
                    category: .performance,
                    severity: .medium,
                    title: "Critically Low Storage (\(String(format: "%.1f", freeGB)) GB Free)",
                    summary: "Very low free storage prevents iOS security updates from installing and slows system operations.",
                    remediation: [
                        RemediationStep(order: 1, instruction: "Free up space so iOS security updates can download and install.", settingsPath: "Settings > General > iPhone Storage")
                    ]
                )
            )
        }

        // 5. Rapid battery drain while unplugged
        if history.count >= 2,
           let first = history.first,
           first.batteryState == .unplugged,
           latest.batteryState == .unplugged {
            let hours = latest.timestamp.timeIntervalSince(first.timestamp) / 3600.0
            let drop = first.batteryLevel - latest.batteryLevel
            if hours >= 0.25, drop > 0, (drop / hours) >= thresholds.rapidBatteryDropPerHour {
                let ratePct = Int((drop / hours) * 100)
                findings.append(
                    RiskFinding(
                        category: .performance,
                        severity: .medium,
                        title: "Abnormal Battery Drain (~\(ratePct)%/hr)",
                        summary: "Battery is draining faster than expected while unplugged. Persistent drain while idle can indicate rogue background activity or stalkerware GPS polling.",
                        remediation: [
                            RemediationStep(order: 1, instruction: "Inspect 24-hour Battery Activity for unfamiliar apps or Background Activity spikes.", settingsPath: "Settings > Battery"),
                            RemediationStep(order: 2, instruction: "Review Location Services set to 'Always'.", settingsPath: "Settings > Privacy & Security > Location Services")
                        ]
                    )
                )
            }
        }

        return findings
    }
}
