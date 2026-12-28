import XCTest
@testable import NetworkShield

final class NetworkShieldTests: XCTestCase {
    func testSubdomainMatchesParentIOC() {
        let match = IOCDatabase.defaultBundled.match(domain: "ads.sub.doubleclick.net")
        XCTAssertNotNil(match)
        XCTAssertEqual(match?.category, .tracker)
    }

    func testTrafficAnalyzerBlocksSpywareAndFlagsBackgroundBurst() {
        let analyzer = TrafficAnalyzer(blockingEnabled: true)

        let spywareEvent = analyzer.inspect(domain: "beacon.stalkerware-sync.invalid")
        XCTAssertEqual(spywareEvent.disposition, .blocked)
        XCTAssertEqual(spywareEvent.matchedCategory, .spyware)

        let burstEvent = analyzer.inspect(
            domain: "unknown-upload.example",
            bytesSent: 25 * 1024 * 1024,
            isBackgroundTransfer: true
        )
        XCTAssertEqual(burstEvent.disposition, .suspicious)

        let findings = analyzer.findings(from: [spywareEvent, burstEvent])
        XCTAssertEqual(findings.count, 2)
    }
}
