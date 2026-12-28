import Foundation

public enum ThermalLevel: String, Codable, CaseIterable, Sendable {
    case nominal
    case fair
    case serious
    case critical

    public var displayName: String {
        rawValue.capitalized
    }
}

public enum BatteryChargeState: String, Codable, Sendable {
    case unknown
    case unplugged
    case charging
    case full
}

public enum NetworkInterfaceKind: String, Codable, Sendable {
    case wifi
    case cellular
    case wired
    case unavailable
}

/// Point-in-time snapshot of iPhone hardware and performance telemetry.
public struct PerformanceSnapshot: Identifiable, Codable, Equatable, Sendable {
    public let id: UUID
    public let timestamp: Date
    /// Normalized CPU usage from 0.0 to 1.0.
    public let cpuUsage: Double
    /// Memory used in megabytes.
    public let memoryUsedMB: Double
    /// Total physical RAM in megabytes.
    public let memoryTotalMB: Double
    /// Used storage in gigabytes.
    public let storageUsedGB: Double
    /// Total storage in gigabytes.
    public let storageTotalGB: Double
    /// Battery level from 0.0 to 1.0 (negative if unavailable).
    public let batteryLevel: Double
    public let batteryState: BatteryChargeState
    public let thermalLevel: ThermalLevel
    public let networkInterface: NetworkInterfaceKind
    /// Optional measured network latency in milliseconds.
    public let latencyMs: Double?

    public var memoryUsageRatio: Double {
        guard memoryTotalMB > 0 else { return 0 }
        return min(1.0, max(0.0, memoryUsedMB / memoryTotalMB))
    }

    public var storageUsageRatio: Double {
        guard storageTotalGB > 0 else { return 0 }
        return min(1.0, max(0.0, storageUsedGB / storageTotalGB))
    }

    public init(
        id: UUID = UUID(),
        timestamp: Date = Date(),
        cpuUsage: Double,
        memoryUsedMB: Double,
        memoryTotalMB: Double,
        storageUsedGB: Double,
        storageTotalGB: Double,
        batteryLevel: Double,
        batteryState: BatteryChargeState,
        thermalLevel: ThermalLevel,
        networkInterface: NetworkInterfaceKind,
        latencyMs: Double? = nil
    ) {
        self.id = id
        self.timestamp = timestamp
        self.cpuUsage = cpuUsage
        self.memoryUsedMB = memoryUsedMB
        self.memoryTotalMB = memoryTotalMB
        self.storageUsedGB = storageUsedGB
        self.storageTotalGB = storageTotalGB
        self.batteryLevel = batteryLevel
        self.batteryState = batteryState
        self.thermalLevel = thermalLevel
        self.networkInterface = networkInterface
        self.latencyMs = latencyMs
    }
}
