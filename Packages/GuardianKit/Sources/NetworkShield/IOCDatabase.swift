import Foundation

/// On-device threat indicator database with fast exact and parent-subdomain matching.
/// No DNS queries ever leave the device for reputation lookups.
public struct IOCDatabase: Sendable {
    private let indicatorsByDomain: [String: DomainIndicator]

    public init(indicators: [DomainIndicator]) {
        var map: [String: DomainIndicator] = [:]
        for item in indicators {
            map[item.domain] = item
        }
        self.indicatorsByDomain = map
    }

    /// Matches an exact domain or any parent suffix (e.g. `sub.tracker.example` matches `tracker.example`).
    public func match(domain rawDomain: String) -> DomainIndicator? {
        let normalized = rawDomain
            .lowercased()
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .trimmingCharacters(in: CharacterSet(charactersIn: "."))

        guard !normalized.isEmpty else { return nil }

        if let exact = indicatorsByDomain[normalized] {
            return exact
        }

        let labels = normalized.split(separator: ".")
        guard labels.count > 2 else { return nil }

        for startIndex in 1..<(labels.count - 1) {
            let candidate = labels[startIndex...].joined(separator: ".")
            if let match = indicatorsByDomain[candidate] {
                return match
            }
        }
        return nil
    }

    public var allIndicators: [DomainIndicator] {
        Array(indicatorsByDomain.values).sorted { $0.domain < $1.domain }
    }

    /// Bundled starter indicators for trackers, telemetry brokers, and example malware/spyware IOCs.
    public static let defaultBundled = IOCDatabase(indicators: [
        DomainIndicator(domain: "doubleclick.net", category: .tracker, reason: "Cross-app advertising tracker"),
        DomainIndicator(domain: "app-measurement.com", category: .tracker, reason: "Mobile analytics telemetry endpoint"),
        DomainIndicator(domain: "graph.instagram.com", category: .tracker, reason: "Social SDK tracking beacon"),
        DomainIndicator(domain: "ads.mopub.com", category: .adware, reason: "Mobile ad exchange endpoint"),
        DomainIndicator(domain: "telemetry.sdk.example", category: .tracker, reason: "Third-party behavioral telemetry"),
        DomainIndicator(domain: "c2-dropper.invalid", category: .malwareC2, reason: "Known command-and-control indicator (test IOC)"),
        DomainIndicator(domain: "stalkerware-sync.invalid", category: .spyware, reason: "Known spyware exfiltration indicator (test IOC)")
    ])
}
