import XCTest
@testable import PerformanceMonitor

final class PerformanceMonitorTests: XCTestCase {
    func testDetectsSustainedCPUAndThermalThrottling() {
        let now = Date()
        let history = (0..<3).map { idx in
            PerformanceSnapshot(
                timestamp: now.addingTimeInterval(TimeInterval(idx * 60)),
                cpuUsage: 0.91,
                memoryUsedMB: 4_000,
                memoryTotalMB: 6_144,
                storageUsedGB: 100,
                storageTotalGB: 256,
                batteryLevel: 0.80,
                batteryState: .unplugged,
                thermalLevel: .serious,
                networkInterface: .wifi
            )
        }

        let detector = PerformanceAnomalyDetector()
        let findings = detector.evaluate(history: history)
        XCTAssertTrue(findings.contains { $0.title.contains("Sustained High CPU") })
        XCTAssertTrue(findings.contains { $0.title.contains("Elevated Thermal State") })
    }

    func testHealthyHistoryProducesNoFindings() {
        let detector = PerformanceAnomalyDetector()
        let findings = detector.evaluate(history: PerformanceSnapshot.previewHistory)
        XCTAssertTrue(findings.isEmpty)
    }
}
