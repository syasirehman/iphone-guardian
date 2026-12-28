import Foundation
#if canImport(Darwin)
import Darwin
#endif
#if canImport(UIKit)
import UIKit
#endif

public protocol MetricsCollecting: Sendable {
    func captureSnapshot() -> PerformanceSnapshot
}

/// Captures live device performance metrics using standard Apple frameworks (Mach, ProcessInfo, FileManager, UIDevice).
public struct SystemMetricsCollector: MetricsCollecting, Sendable {
    public init() {}

    public func captureSnapshot() -> PerformanceSnapshot {
        let totalRAMBytes = Double(ProcessInfo.processInfo.physicalMemory)
        let totalRAMMB = totalRAMBytes / (1024 * 1024)
        let usedRAMMB = Self.currentResidentMemoryMB()
        let cpu = Self.currentAppCPUUsage()
        let (usedStorageGB, totalStorageGB) = Self.storageMetricsGB()
        let thermal = Self.mapThermalState(ProcessInfo.processInfo.thermalState)
        let (batteryLevel, batteryState) = Self.batteryMetrics()

        return PerformanceSnapshot(
            timestamp: Date(),
            cpuUsage: cpu,
            memoryUsedMB: usedRAMMB,
            memoryTotalMB: totalRAMMB,
            storageUsedGB: usedStorageGB,
            storageTotalGB: totalStorageGB,
            batteryLevel: batteryLevel,
            batteryState: batteryState,
            thermalLevel: thermal,
            networkInterface: .wifi,
            latencyMs: nil
        )
    }

    private static func currentResidentMemoryMB() -> Double {
        #if canImport(Darwin)
        var info = task_vm_info_data_t()
        var count = mach_msg_type_number_t(MemoryLayout<task_vm_info>.size) / 4
        let kerr = withUnsafeMutablePointer(to: &info) {
            $0.withMemoryRebound(to: integer_t.self, capacity: Int(count)) {
                task_info(mach_task_self_, task_flavor_t(TASK_VM_INFO), $0, &count)
            }
        }
        guard kerr == KERN_SUCCESS else { return 0 }
        return Double(info.phys_footprint) / (1024 * 1024)
        #else
        return 0
        #endif
    }

    private static func currentAppCPUUsage() -> Double {
        #if canImport(Darwin)
        var threadsList: thread_act_array_t?
        var threadsCount = mach_msg_type_number_t(0)
        let result = task_threads(mach_task_self_, &threadsList, &threadsCount)
        guard result == KERN_SUCCESS, let list = threadsList else { return 0 }
        defer {
            let size = vm_size_t(Int(threadsCount) * MemoryLayout<thread_t>.stride)
            vm_deallocate(mach_task_self_, vm_address_t(bitPattern: list), size)
        }

        var totalUsage: Double = 0
        for index in 0..<Int(threadsCount) {
            var threadInfo = thread_basic_info()
            var infoCount = mach_msg_type_number_t(THREAD_INFO_MAX)
            let kr = withUnsafeMutablePointer(to: &threadInfo) {
                $0.withMemoryRebound(to: integer_t.self, capacity: Int(infoCount)) {
                    thread_info(list[index], thread_flavor_t(THREAD_BASIC_INFO), $0, &infoCount)
                }
            }
            if kr == KERN_SUCCESS && (threadInfo.flags & TH_FLAGS_IDLE) == 0 {
                totalUsage += Double(threadInfo.cpu_usage) / Double(TH_USAGE_SCALE)
            }
        }
        let cores = max(1, ProcessInfo.processInfo.processorCount)
        return min(1.0, max(0.0, totalUsage / Double(cores)))
        #else
        return 0
        #endif
    }

    private static func storageMetricsGB() -> (used: Double, total: Double) {
        let homeURL = URL(fileURLWithPath: NSHomeDirectory())
        do {
            let values = try homeURL.resourceValues(forKeys: [
                .volumeTotalCapacityKey,
                .volumeAvailableCapacityForImportantUsageKey,
                .volumeAvailableCapacityKey
            ])
            let totalBytes = Double(values.volumeTotalCapacity ?? 0)
            let availableBytes = Double(
                values.volumeAvailableCapacityForImportantUsage
                    .map(Int64.init)
                    ?? values.volumeAvailableCapacity.map(Int64.init)
                    ?? 0
            )
            let gb = 1_000_000_000.0
            let totalGB = totalBytes / gb
            let usedGB = max(0, (totalBytes - availableBytes) / gb)
            return (usedGB, totalGB)
        } catch {
            return (0, 0)
        }
    }

    private static func mapThermalState(_ state: ProcessInfo.ThermalState) -> ThermalLevel {
        switch state {
        case .nominal: return .nominal
        case .fair: return .fair
        case .serious: return .serious
        case .critical: return .critical
        @unknown default: return .nominal
        }
    }

    private static func batteryMetrics() -> (Double, BatteryChargeState) {
        #if os(iOS) && canImport(UIKit)
        // Accessing UIDevice safely; callers should enable isBatteryMonitoringEnabled on MainActor at startup.
        let level = Double(UIDevice.current.batteryLevel)
        let state: BatteryChargeState
        switch UIDevice.current.batteryState {
        case .unplugged: state = .unplugged
        case .charging: state = .charging
        case .full: state = .full
        case .unknown: state = .unknown
        @unknown default: state = .unknown
        }
        return (level < 0 ? 1.0 : level, state)
        #else
        return (1.0, .unknown)
        #endif
    }
}

/// Deterministic mock collector for SwiftUI previews, Simulator demos, and unit tests.
public struct MockMetricsCollector: MetricsCollecting, Sendable {
    private let baseSnapshot: PerformanceSnapshot

    public init(baseSnapshot: PerformanceSnapshot = .previewHealthy) {
        self.baseSnapshot = baseSnapshot
    }

    public func captureSnapshot() -> PerformanceSnapshot {
        baseSnapshot
    }
}

public extension PerformanceSnapshot {
    static let previewHealthy = PerformanceSnapshot(
        cpuUsage: 0.24,
        memoryUsedMB: 2_950,
        memoryTotalMB: 6_144,
        storageUsedGB: 142.4,
        storageTotalGB: 256.0,
        batteryLevel: 0.82,
        batteryState: .unplugged,
        thermalLevel: .nominal,
        networkInterface: .wifi,
        latencyMs: 18.5
    )

    static let previewHistory: [PerformanceSnapshot] = {
        let now = Date()
        let cpuSeries: [Double] = [0.18, 0.22, 0.31, 0.27, 0.45, 0.36, 0.24]
        let memSeries: [Double] = [2600, 2720, 2890, 2810, 3250, 3040, 2950]
        return zip(cpuSeries.indices, zip(cpuSeries, memSeries)).map { idx, pair in
            PerformanceSnapshot(
                timestamp: now.addingTimeInterval(TimeInterval((idx - 6) * 300)),
                cpuUsage: pair.0,
                memoryUsedMB: pair.1,
                memoryTotalMB: 6_144,
                storageUsedGB: 142.4,
                storageTotalGB: 256.0,
                batteryLevel: max(0.1, 0.88 - Double(idx) * 0.01),
                batteryState: .unplugged,
                thermalLevel: pair.0 > 0.4 ? .fair : .nominal,
                networkInterface: .wifi,
                latencyMs: 16.0 + Double(idx) * 1.4
            )
        }
    }()
}
