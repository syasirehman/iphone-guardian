import Foundation

public enum ThreatDisposition: String, Codable, CaseIterable, Sendable {
    case allowed
    case blocked
    case suspicious
    case malicious

    public var displayName: String {
        rawValue.capitalized
    }
}

public enum ThreatCategory: String, Codable, CaseIterable, Sendable {
    case tracker
    case adware
    case phishing
    case malwareC2
    case spyware
    case customBlock
}

/// A local threat intelligence entry matching domains or suffixes.
public struct DomainIndicator: Identifiable, Codable, Hashable, Sendable {
    public let id: UUID
    public let domain: String
    public let category: ThreatCategory
    public let reason: String

    public init(
        id: UUID = UUID(),
        domain: String,
        category: ThreatCategory,
        reason: String
    ) {
        self.id = id
        self.domain = domain.lowercased().trimmingCharacters(in: .whitespacesAndNewlines)
        self.category = category
        self.reason = reason
    }
}

/// Logged outbound DNS/connection event captured by the local NetworkExtension.
public struct NetworkFlowEvent: Identifiable, Codable, Hashable, Sendable {
    public let id: UUID
    public let timestamp: Date
    public let domain: String
    public let destinationIP: String?
    public let bytesSent: Int64
    public let bytesReceived: Int64
    public let isBackgroundTransfer: Bool
    public let disposition: ThreatDisposition
    public let matchedCategory: ThreatCategory?
    public let note: String?

    public init(
        id: UUID = UUID(),
        timestamp: Date = Date(),
        domain: String,
        destinationIP: String? = nil,
        bytesSent: Int64 = 0,
        bytesReceived: Int64 = 0,
        isBackgroundTransfer: Bool = false,
        disposition: ThreatDisposition = .allowed,
        matchedCategory: ThreatCategory? = nil,
        note: String? = nil
    ) {
        self.id = id
        self.timestamp = timestamp
        self.domain = domain.lowercased()
        self.destinationIP = destinationIP
        self.bytesSent = bytesSent
        self.bytesReceived = bytesReceived
        self.isBackgroundTransfer = isBackgroundTransfer
        self.disposition = disposition
        self.matchedCategory = matchedCategory
        self.note = note
    }
}
