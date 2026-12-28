import XCTest
@testable import PrivacyAudit

final class PrivacyAuditTests: XCTestCase {
    func testFlaggedItemsProduceFindings() {
        let manager = PrivacyAuditManager()
        var items = PrivacyAuditManager.defaultChecklist()
        XCTAssertFalse(items.isEmpty)

        items[0].state = .actionNeeded
        items[1].state = .verifiedSafe

        let findings = manager.findings(from: items)
        XCTAssertEqual(findings.count, 1)
        XCTAssertGreaterThan(manager.completionRatio(for: items), 0)
    }
}
