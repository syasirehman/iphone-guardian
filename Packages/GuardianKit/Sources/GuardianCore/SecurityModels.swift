import Foundation

/// Severity level for any security, privacy, network, or performance finding.
public enum Severity: String, Codable, CaseIterable, Comparable, Sendable {
    case info
    case low
    case medium
    case high
    case critical

    private var rank: Int {
        switch self {
        case .info: return 0
        case .low: return 1
        case .medium: return 2
        case .high: return 3
        case .critical: return 4
        }
    }

    public static func < (lhs: Severity, rhs: Severity) -> Bool {
        lhs.rank < rhs.rank
    }

    /// Default score penalty deducted from a category's 100-point budget.
    public var defaultPenalty: Int {
        switch self {
        case .info: return 0
        case .low: return 5
        case .medium: return 15
        case .high: return 30
        case .critical: return 55
        }
    }
}

/// High-level pillar of the unified Security & Privacy Score.
public enum SecurityCategory: String, Codable, CaseIterable, Sendable {
    case integrity
    case network
    case privacy
    case performance

    public var displayName: String {
        switch self {
        case .integrity: return "Device Integrity"
        case .network: return "Network & Data"
        case .privacy: return "Privacy & Permissions"
        case .performance: return "Performance & Health"
        }
    }

    /// Relative weight in the overall 0–100 score (sums to 1.0).
    public var weight: Double {
        switch self {
        case .integrity: return 0.35
        case .network: return 0.25
        case .privacy: return 0.25
        case .performance: return 0.15
        }
    }
}

/// Actionable remediation step shown to the user in plain language.
public struct RemediationStep: Identifiable, Codable, Hashable, Sendable {
    public let id: UUID
    public let order: Int
    public let instruction: String
    public let settingsPath: String?

    public init(
        id: UUID = UUID(),
        order: Int,
        instruction: String,
        settingsPath: String? = nil
    ) {
        self.id = id
        self.order = order
        self.instruction = instruction
        self.settingsPath = settingsPath
    }
}

/// Unified finding emitted by any Guardian module.
public struct RiskFinding: Identifiable, Codable, Hashable, Sendable {
    public let id: UUID
    public let category: SecurityCategory
    public let severity: Severity
    public let title: String
    public let summary: String
    public let technicalDetail: String?
    public let detectedAt: Date
    public let remediation: [RemediationStep]

    public init(
        id: UUID = UUID(),
        category: SecurityCategory,
        severity: Severity,
        title: String,
        summary: String,
        technicalDetail: String? = nil,
        detectedAt: Date = Date(),
        remediation: [RemediationStep] = []
    ) {
        self.id = id
        self.category = category
        self.severity = severity
        self.title = title
        self.summary = summary
        self.technicalDetail = technicalDetail
        self.detectedAt = detectedAt
        self.remediation = remediation
    }
}

/// Category breakdown and overall 0–100 score.
public struct SecurityScoreReport: Codable, Equatable, Sendable {
    public let overallScore: Int
    public let categoryScores: [SecurityCategory: Int]
    public let findings: [RiskFinding]
    public let generatedAt: Date

    public var grade: String {
        switch overallScore {
        case 90...100: return "Excellent"
        case 75..<90: return "Good"
        case 50..<75: return "Needs Attention"
        default: return "At Risk"
        }
    }

    public init(
        overallScore: Int,
        categoryScores: [SecurityCategory: Int],
        findings: [RiskFinding],
        generatedAt: Date = Date()
    ) {
        self.overallScore = overallScore
        self.categoryScores = categoryScores
        self.findings = findings
        self.generatedAt = generatedAt
    }
}
