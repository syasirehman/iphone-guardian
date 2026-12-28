import Foundation
import GuardianCore

/// Manages privacy permission audits, configuration profile/VPN/keyboard checks, and score findings.
public struct PrivacyAuditManager: Sendable {
    public init() {}

    public static func defaultChecklist() -> [PrivacyAuditItem] {
        var items: [PrivacyAuditItem] = [
            PrivacyAuditItem(
                id: "config_profiles",
                title: "Configuration Profiles & MDM",
                subtitle: "Verify no unknown VPN, DNS, or Device Management profiles are installed.",
                settingsPath: "Settings > General > VPN & Device Management",
                riskSeverityIfFlagged: .high
            ),
            PrivacyAuditItem(
                id: "enterprise_certs",
                title: "Root & Enterprise Certificates",
                subtitle: "Ensure no unrecognized third-party root certificates have Full Trust enabled.",
                settingsPath: "Settings > General > About > Certificate Trust Settings",
                riskSeverityIfFlagged: .critical
            ),
            PrivacyAuditItem(
                id: "custom_keyboards",
                title: "Third-Party Keyboards & Full Access",
                subtitle: "Audit keyboards with 'Allow Full Access' to prevent keylogging.",
                settingsPath: "Settings > General > Keyboard > Keyboards",
                riskSeverityIfFlagged: .high
            ),
            PrivacyAuditItem(
                id: "stolen_device_protection",
                title: "Stolen Device Protection & Safety Check",
                subtitle: "Confirm Stolen Device Protection is enabled and review shared access in Safety Check.",
                settingsPath: "Settings > Privacy & Security > Safety Check",
                riskSeverityIfFlagged: .medium
            ),
            PrivacyAuditItem(
                id: "app_privacy_report",
                title: "Apple App Privacy Report",
                subtitle: "Turn on App Privacy Report to log which apps access sensors and contact domains.",
                settingsPath: "Settings > Privacy & Security > App Privacy Report",
                riskSeverityIfFlagged: .low
            )
        ]

        items.append(contentsOf: PermissionKind.allCases.map { kind in
            PrivacyAuditItem(
                id: "perm_\(kind.rawValue)",
                title: "\(kind.displayName) Audit",
                subtitle: kind.riskGuidance,
                settingsPath: kind.settingsPath,
                riskSeverityIfFlagged: kind == .location || kind == .microphone || kind == .camera ? .medium : .low
            )
        })

        return items
    }

    public func findings(from items: [PrivacyAuditItem]) -> [RiskFinding] {
        items.compactMap { item in
            switch item.state {
            case .verifiedSafe:
                return nil
            case .actionNeeded:
                return RiskFinding(
                    category: .privacy,
                    severity: item.riskSeverityIfFlagged,
                    title: "Privacy Action Needed: \(item.title)",
                    summary: item.subtitle,
                    remediation: [
                        RemediationStep(order: 1, instruction: "Review and remediate this setting.", settingsPath: item.settingsPath)
                    ]
                )
            case .unreviewed:
                return nil
            }
        }
    }

    public func completionRatio(for items: [PrivacyAuditItem]) -> Double {
        guard !items.isEmpty else { return 1.0 }
        let reviewed = items.filter { $0.state != .unreviewed }.count
        return Double(reviewed) / Double(items.count)
    }
}
