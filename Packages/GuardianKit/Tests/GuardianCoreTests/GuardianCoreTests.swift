import XCTest
@testable import GuardianCore

final class GuardianCoreTests: XCTestCase {
    func testCleanDeviceScores100() {
        let calculator = SecurityScoreCalculator()
        let report = calculator.calculate(findings: [])
        XCTAssertEqual(report.overallScore, 100)
        XCTAssertEqual(report.grade, "Excellent")
    }

    func testCriticalIntegrityCapsOverallScore() {
        let calculator = SecurityScoreCalculator()
        let finding = RiskFinding(
            category: .integrity,
            severity: .critical,
            title: "Jailbreak Detected",
            summary: "Compromised system partition"
        )
        let report = calculator.calculate(findings: [finding])
        XCTAssertLessThanOrEqual(report.overallScore, 45)
        XCTAssertEqual(report.grade, "At Risk")
    }

    func testInMemorySecureStoreRoundTrip() throws {
        let store = InMemorySecureStore()
        try store.save(["tracker.example"], forKey: "blocklist")
        let loaded = try store.load([String].self, forKey: "blocklist")
        XCTAssertEqual(loaded, ["tracker.example"])
        try store.remove(forKey: "blocklist")
        XCTAssertNil(try store.load([String].self, forKey: "blocklist"))
    }
}
