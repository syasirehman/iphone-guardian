import XCTest
@testable import IntegrityChecker

private struct StubIntegrityEnvironment: IntegrityEnvironment {
    var existingPaths: Set<String> = []
    var writableOutsideSandbox: Bool = false
    var dylibs: [String] = []
    var debuggerAttached: Bool = false
    var proxyHost: String? = nil
    var keyboards: [String] = []
    var osVersion: Int = 18
    var simulator: Bool = false

    func fileExists(atPath path: String) -> Bool { existingPaths.contains(path) }
    func canWriteOutsideSandbox() -> Bool { writableOutsideSandbox }
    func loadedDylibPaths() -> [String] { dylibs }
    func isDebuggerAttached() -> Bool { debuggerAttached }
    func activeProxyHost() -> String? { proxyHost }
    func thirdPartyKeyboardIdentifiers() -> [String] { keyboards }
    func osMajorVersion() -> Int { osVersion }
    func isSimulator() -> Bool { simulator }
}

final class IntegrityCheckerTests: XCTestCase {
    func testCleanEnvironmentPassesAllChecks() {
        let scanner = DeviceIntegrityScanner(environment: StubIntegrityEnvironment())
        let results = scanner.runFullScan()
        XCTAssertTrue(results.allSatisfy { $0.status == .passed })
        XCTAssertTrue(scanner.findings(from: results).isEmpty)
    }

    func testCompromisedEnvironmentFlagsJailbreakProxyAndKeyboard() {
        let env = StubIntegrityEnvironment(
            existingPaths: ["/Applications/Sileo.app"],
            dylibs: ["/usr/lib/frida-agent.dylib"],
            proxyHost: "10.0.0.55",
            keyboards: ["com.untrusted.customkeyboard"]
        )
        let scanner = DeviceIntegrityScanner(environment: env)
        let results = scanner.runFullScan()
        let findings = scanner.findings(from: results)

        XCTAssertTrue(findings.contains { $0.title.contains("Jailbreak Artifacts") })
        XCTAssertTrue(findings.contains { $0.title.contains("Injected Libraries") })
        XCTAssertTrue(findings.contains { $0.title.contains("Proxy Configured") })
        XCTAssertTrue(findings.contains { $0.title.contains("Third-Party Keyboards") })
    }
}
