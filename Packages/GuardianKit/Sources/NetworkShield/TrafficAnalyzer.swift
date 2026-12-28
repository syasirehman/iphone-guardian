import Foundation
import GuardianCore

/// Evaluates outbound domains and flow volumes locally, applying blocklists and exfiltration heuristics.
public struct TrafficAnalyzer: Sendable {
    public let iocDatabase: IOCDatabase
    public let customBlockedDomains: Set<String>
    public let blockingEnabled: Bool
    /// Threshold in bytes for flagging an unusually large background upload burst.
    public let suspiciousBackgroundUploadBytes: Int64

    public init(
        iocDatabase: IOCDatabase = .defaultBundled,
        customBlockedDomains: Set<String> = [],
        blockingEnabled: Bool = true,
        suspiciousBackgroundUploadBytes: Int64 = 15 * 1024 * 1024
    ) {
        self.iocDatabase = iocDatabase
        self.customBlockedDomains = Set(customBlockedDomains.map { $0.lowercased() })
        self.blockingEnabled = blockingEnabled
        self.suspiciousBackgroundUploadBytes = suspiciousBackgroundUploadBytes
    }

    /// Evaluates a single outbound query/flow and returns its classified event.
    public func inspect(
        domain: String,
        destinationIP: String? = nil,
        bytesSent: Int64 = 0,
        bytesReceived: Int64 = 0,
        isBackgroundTransfer: Bool = false,
        timestamp: Date = Date()
    ) -> NetworkFlowEvent {
        let normalized = domain.lowercased().trimmingCharacters(in: .whitespacesAndNewlines)

        if customBlockedDomains.contains(normalized) {
            return NetworkFlowEvent(
                timestamp: timestamp,
                domain: normalized,
                destinationIP: destinationIP,
                bytesSent: bytesSent,
                bytesReceived: bytesReceived,
                isBackgroundTransfer: isBackgroundTransfer,
                disposition: blockingEnabled ? .blocked : .suspicious,
                matchedCategory: .customBlock,
                note: "Matched user custom blocklist"
            )
        }

        if let indicator = iocDatabase.match(domain: normalized) {
            let disposition: ThreatDisposition
            if blockingEnabled {
                disposition = .blocked
            } else if indicator.category == .malwareC2 || indicator.category == .spyware {
                disposition = .malicious
            } else {
                disposition = .suspicious
            }
            return NetworkFlowEvent(
                timestamp: timestamp,
                domain: normalized,
                destinationIP: destinationIP,
                bytesSent: bytesSent,
                bytesReceived: bytesReceived,
                isBackgroundTransfer: isBackgroundTransfer,
                disposition: disposition,
                matchedCategory: indicator.category,
                note: indicator.reason
            )
        }

        if isBackgroundTransfer && bytesSent >= suspiciousBackgroundUploadBytes {
            return NetworkFlowEvent(
                timestamp: timestamp,
                domain: normalized,
                destinationIP: destinationIP,
                bytesSent: bytesSent,
                bytesReceived: bytesReceived,
                isBackgroundTransfer: true,
                disposition: .suspicious,
                matchedCategory: nil,
                note: "Unusually large background data upload (\(bytesSent / (1024 * 1024)) MB)"
            )
        }

        return NetworkFlowEvent(
            timestamp: timestamp,
            domain: normalized,
            destinationIP: destinationIP,
            bytesSent: bytesSent,
            bytesReceived: bytesReceived,
            isBackgroundTransfer: isBackgroundTransfer,
            disposition: .allowed
        )
    }

    /// Converts logged network events into unified RiskFindings for the Security Score.
    public func findings(from events: [NetworkFlowEvent]) -> [RiskFinding] {
        var results: [RiskFinding] = []

        let highRiskEvents = events.filter {
            $0.matchedCategory == .malwareC2 || $0.matchedCategory == .spyware
        }
        if !highRiskEvents.isEmpty {
            let domains = Array(Set(highRiskEvents.map(\.domain))).sorted().joined(separator: ", ")
            results.append(
                RiskFinding(
                    category: .network,
                    severity: .critical,
                    title: "Malware / Spyware Network Indicator Detected",
                    summary: "Outbound connection attempts matched known spyware or C2 indicators: \(domains).",
                    technicalDetail: "\(highRiskEvents.count) event(s) matched high-severity IOCs.",
                    remediation: [
                        RemediationStep(order: 1, instruction: "Keep Local Network Shield enabled to block these domains immediately."),
                        RemediationStep(order: 2, instruction: "Enable Lockdown Mode and run the Companion Forensics CLI against an iPhone backup.", settingsPath: "Settings > Privacy & Security > Lockdown Mode")
                    ]
                )
            )
        }

        let suspiciousUploads = events.filter {
            $0.isBackgroundTransfer && $0.bytesSent >= suspiciousBackgroundUploadBytes
        }
        if !suspiciousUploads.isEmpty {
            let domains = Array(Set(suspiciousUploads.map(\.domain))).sorted().joined(separator: ", ")
            results.append(
                RiskFinding(
                    category: .network,
                    severity: .high,
                    title: "Unusual Background Data Exfiltration Spike",
                    summary: "Large background uploads were observed to: \(domains).",
                    remediation: [
                        RemediationStep(order: 1, instruction: "Inspect recently used apps and disable Background App Refresh for untrusted apps.", settingsPath: "Settings > General > Background App Refresh"),
                        RemediationStep(order: 2, instruction: "Block unrecognized domains in Network Shield.")
                    ]
                )
            )
        }

        let unblockedTrackers = events.filter {
            $0.disposition == .suspicious && ($0.matchedCategory == .tracker || $0.matchedCategory == .adware)
        }
        if !unblockedTrackers.isEmpty {
            results.append(
                RiskFinding(
                    category: .network,
                    severity: .low,
                    title: "Active Tracker Connections (\(unblockedTrackers.count))",
                    summary: "Apps are contacting advertising or behavioral telemetry endpoints while blocking is disabled.",
                    remediation: [
                        RemediationStep(order: 1, instruction: "Enable Local Blocking in the Network Shield tab.")
                    ]
                )
            )
        }

        return results
    }
}

public extension NetworkFlowEvent {
    static let previewSamples: [NetworkFlowEvent] = {
        let now = Date()
        return [
            NetworkFlowEvent(
                timestamp: now.addingTimeInterval(-45),
                domain: "apple.com",
                destinationIP: "17.253.144.10",
                bytesSent: 1_240,
                bytesReceived: 18_400,
                disposition: .allowed
            ),
            NetworkFlowEvent(
                timestamp: now.addingTimeInterval(-120),
                domain: "pagead2.doubleclick.net",
                destinationIP: "142.250.190.2",
                bytesSent: 620,
                bytesReceived: 0,
                isBackgroundTransfer: true,
                disposition: .blocked,
                matchedCategory: .tracker,
                note: "Cross-app advertising tracker"
            ),
            NetworkFlowEvent(
                timestamp: now.addingTimeInterval(-310),
                domain: "app-measurement.com",
                destinationIP: "142.250.72.14",
                bytesSent: 940,
                bytesReceived: 0,
                isBackgroundTransfer: true,
                disposition: .blocked,
                matchedCategory: .tracker,
                note: "Mobile analytics telemetry endpoint"
            ),
            NetworkFlowEvent(
                timestamp: now.addingTimeInterval(-640),
                domain: "icloud-content.com",
                destinationIP: "17.248.180.55",
                bytesSent: 42_000,
                bytesReceived: 215_000,
                disposition: .allowed
            )
        ]
    }()
}
