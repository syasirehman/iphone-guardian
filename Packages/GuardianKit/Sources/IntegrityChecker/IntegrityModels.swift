import Foundation
import GuardianCore

public enum IntegrityCheckStatus: String, Codable, Sendable {
    case passed
    case warning
    case failed
    case unavailable
}

public struct IntegrityCheckResult: Identifiable, Codable, Hashable, Sendable {
    public let id: String
    public let title: String
    public let status: IntegrityCheckStatus
    public let detail: String
    public let severity: Severity
    public let remediation: [RemediationStep]

    public init(
        id: String,
        title: String,
        status: IntegrityCheckStatus,
        detail: String,
        severity: Severity = .info,
        remediation: [RemediationStep] = []
    ) {
        self.id = id
        self.title = title
        self.status = status
        self.detail = detail
        self.severity = severity
        self.remediation = remediation
    }

    public func toRiskFinding() -> RiskFinding? {
        guard status == .warning || status == .failed else { return nil }
        return RiskFinding(
            category: .integrity,
            severity: severity,
            title: title,
            summary: detail,
            remediation: remediation
        )
    }
}

/// Environment adapter allowing deterministic unit tests and Simulator mocks without touching host state.
public protocol IntegrityEnvironment: Sendable {
    func fileExists(atPath path: String) -> Bool
    func canWriteOutsideSandbox() -> Bool
    func loadedDylibPaths() -> [String]
    func isDebuggerAttached() -> Bool
    func activeProxyHost() -> String?
    func thirdPartyKeyboardIdentifiers() -> [String]
    func osMajorVersion() -> Int
    func isSimulator() -> Bool
}
