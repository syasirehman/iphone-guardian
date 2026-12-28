import Foundation

/// Calculates a deterministic 0–100 Security & Privacy Score from findings across all modules.
public struct SecurityScoreCalculator: Sendable {
    public init() {}

    public func calculate(findings: [RiskFinding], at date: Date = Date()) -> SecurityScoreReport {
        var categoryScores: [SecurityCategory: Int] = [:]

        for category in SecurityCategory.allCases {
            let categoryFindings = findings.filter { $0.category == category }
            let penalty = categoryFindings.reduce(0) { $0 + $1.severity.defaultPenalty }
            categoryScores[category] = max(0, 100 - penalty)
        }

        let weightedSum = SecurityCategory.allCases.reduce(0.0) { total, category in
            let score = Double(categoryScores[category] ?? 100)
            return total + (score * category.weight)
        }

        // Critical integrity findings cap the overall score to avoid false reassurance.
        let hasCriticalIntegrity = findings.contains {
            $0.category == .integrity && $0.severity == .critical
        }
        let rawOverall = Int(weightedSum.rounded())
        let overall = hasCriticalIntegrity ? min(rawOverall, 45) : max(0, min(100, rawOverall))

        let sortedFindings = findings.sorted { lhs, rhs in
            if lhs.severity != rhs.severity {
                return lhs.severity > rhs.severity
            }
            return lhs.detectedAt > rhs.detectedAt
        }

        return SecurityScoreReport(
            overallScore: overall,
            categoryScores: categoryScores,
            findings: sortedFindings,
            generatedAt: date
        )
    }
}
