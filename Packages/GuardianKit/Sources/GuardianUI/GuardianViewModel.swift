import Foundation
import SwiftUI
import GuardianCore
import PerformanceMonitor
import NetworkShield
import IntegrityChecker
import PrivacyAudit

/// Main observable state coordinating all Guardian modules for the SwiftUI dashboard.
@MainActor
public final class GuardianViewModel: ObservableObject {
    @Published public var performanceHistory: [PerformanceSnapshot]
    @Published public var networkEvents: [NetworkFlowEvent]
    @Published public var customBlockedDomains: Set<String>
    @Published public var localBlockingEnabled: Bool
    @Published public var integrityResults: [IntegrityCheckResult]
    @Published public var privacyChecklist: [PrivacyAuditItem]
    @Published public var scoreReport: SecurityScoreReport

    private let metricsCollector: MetricsCollecting
    private let anomalyDetector: PerformanceAnomalyDetector
    private let integrityScanner: DeviceIntegrityScanner
    private let privacyManager: PrivacyAuditManager
    private let scoreCalculator: SecurityScoreCalculator

    public init(
        metricsCollector: MetricsCollecting = SystemMetricsCollector(),
        anomalyDetector: PerformanceAnomalyDetector = PerformanceAnomalyDetector(),
        integrityScanner: DeviceIntegrityScanner = DeviceIntegrityScanner(),
        privacyManager: PrivacyAuditManager = PrivacyAuditManager(),
        scoreCalculator: SecurityScoreCalculator = SecurityScoreCalculator(),
        initialHistory: [PerformanceSnapshot] = PerformanceSnapshot.previewHistory,
        initialNetworkEvents: [NetworkFlowEvent] = NetworkFlowEvent.previewSamples,
        localBlockingEnabled: Bool = true
    ) {
        self.metricsCollector = metricsCollector
        self.anomalyDetector = anomalyDetector
        self.integrityScanner = integrityScanner
        self.privacyManager = privacyManager
        self.scoreCalculator = scoreCalculator

        self.performanceHistory = initialHistory
        self.networkEvents = initialNetworkEvents
        self.customBlockedDomains = []
        self.localBlockingEnabled = localBlockingEnabled
        self.integrityResults = integrityScanner.runFullScan()
        self.privacyChecklist = PrivacyAuditManager.defaultChecklist()
        self.scoreReport = SecurityScoreReport(overallScore: 100, categoryScores: [:], findings: [])

        recalculateScore()
    }

    public var latestPerformance: PerformanceSnapshot {
        performanceHistory.last ?? .previewHealthy
    }

    public func refreshAll() {
        let snapshot = metricsCollector.captureSnapshot()
        performanceHistory.append(snapshot)
        if performanceHistory.count > 60 {
            performanceHistory.removeFirst(performanceHistory.count - 60)
        }
        integrityResults = integrityScanner.runFullScan()
        recalculateScore()
    }

    public func simulateDomainQuery(_ domain: String, isBackground: Bool = false, bytesSent: Int64 = 1_024) {
        let analyzer = TrafficAnalyzer(
            customBlockedDomains: customBlockedDomains,
            blockingEnabled: localBlockingEnabled
        )
        let event = analyzer.inspect(
            domain: domain,
            bytesSent: bytesSent,
            bytesReceived: 2_048,
            isBackgroundTransfer: isBackground
        )
        networkEvents.insert(event, at: 0)
        recalculateScore()
    }

    public func toggleBlockDomain(_ domain: String) {
        let normalized = domain.lowercased().trimmingCharacters(in: .whitespacesAndNewlines)
        guard !normalized.isEmpty else { return }
        if customBlockedDomains.contains(normalized) {
            customBlockedDomains.remove(normalized)
        } else {
            customBlockedDomains.insert(normalized)
        }
        recalculateScore()
    }

    public func updatePrivacyItem(id: String, state: AuditCheckState) {
        guard let index = privacyChecklist.firstIndex(where: { $0.id == id }) else { return }
        privacyChecklist[index].state = state
        recalculateScore()
    }

    public func recalculateScore() {
        let analyzer = TrafficAnalyzer(
            customBlockedDomains: customBlockedDomains,
            blockingEnabled: localBlockingEnabled
        )
        var allFindings: [RiskFinding] = []
        allFindings.append(contentsOf: anomalyDetector.evaluate(history: performanceHistory))
        allFindings.append(contentsOf: analyzer.findings(from: networkEvents))
        allFindings.append(contentsOf: integrityScanner.findings(from: integrityResults))
        allFindings.append(contentsOf: privacyManager.findings(from: privacyChecklist))

        scoreReport = scoreCalculator.calculate(findings: allFindings)
    }

    public static var preview: GuardianViewModel {
        GuardianViewModel(
            metricsCollector: MockMetricsCollector(),
            initialHistory: PerformanceSnapshot.previewHistory,
            initialNetworkEvents: NetworkFlowEvent.previewSamples
        )
    }
}
