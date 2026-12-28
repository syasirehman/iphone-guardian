import Foundation
import GuardianCore

public enum PermissionKind: String, Codable, CaseIterable, Identifiable, Sendable {
    case camera
    case microphone
    case location
    case contacts
    case photos
    case localNetwork
    case appTracking

    public var id: String { rawValue }

    public var displayName: String {
        switch self {
        case .camera: return "Camera"
        case .microphone: return "Microphone"
        case .location: return "Location Services"
        case .contacts: return "Contacts"
        case .photos: return "Photos"
        case .localNetwork: return "Local Network"
        case .appTracking: return "App Tracking Transparency"
        }
    }

    public var settingsPath: String {
        switch self {
        case .camera: return "Settings > Privacy & Security > Camera"
        case .microphone: return "Settings > Privacy & Security > Microphone"
        case .location: return "Settings > Privacy & Security > Location Services"
        case .contacts: return "Settings > Privacy & Security > Contacts"
        case .photos: return "Settings > Privacy & Security > Photos"
        case .localNetwork: return "Settings > Privacy & Security > Local Network"
        case .appTracking: return "Settings > Privacy & Security > Tracking"
        }
    }

    public var riskGuidance: String {
        switch self {
        case .camera: return "Revoke camera access for apps that do not need photo/video capture."
        case .microphone: return "Watch for the orange status dot and revoke unnecessary microphone permissions."
        case .location: return "Prefer 'While Using the App' over 'Always' and disable Precise Location where unnecessary."
        case .contacts: return "Limit full Contacts access to prevent address-book harvesting."
        case .photos: return "Use 'Limited Access' instead of 'Full Access' whenever possible."
        case .localNetwork: return "Restrict local network scanning to prevent apps from mapping devices on your Wi-Fi."
        case .appTracking: return "Keep 'Allow Apps to Request to Track' turned OFF."
        }
    }
}

public enum AuditCheckState: String, Codable, Sendable {
    case unreviewed
    case verifiedSafe
    case actionNeeded
}

/// A guided privacy or configuration audit item (covers both API-checkable and Settings-guided checks).
public struct PrivacyAuditItem: Identifiable, Codable, Hashable, Sendable {
    public let id: String
    public let title: String
    public let subtitle: String
    public let settingsPath: String
    public let riskSeverityIfFlagged: Severity
    public var state: AuditCheckState

    public init(
        id: String,
        title: String,
        subtitle: String,
        settingsPath: String,
        riskSeverityIfFlagged: Severity,
        state: AuditCheckState = .unreviewed
    ) {
        self.id = id
        self.title = title
        self.subtitle = subtitle
        self.settingsPath = settingsPath
        self.riskSeverityIfFlagged = riskSeverityIfFlagged
        self.state = state
    }
}

/// Transparent capability comparison between Standard iOS and Supervised / MDM setups.
public struct AppManagementCapability: Identifiable, Sendable {
    public let id: String
    public let feature: String
    public let standardIOS: String
    public let supervisedMDM: String

    public static let matrix: [AppManagementCapability] = [
        AppManagementCapability(
            id: "install_apps",
            feature: "Install / Remove Apps",
            standardIOS: "User-initiated via App Store only (iOS sandbox blocks silent installs).",
            supervisedMDM: "Supported via Apple MDM `InstallApplication` / `RemoveApplication` commands."
        ),
        AppManagementCapability(
            id: "full_app_list",
            feature: "Complete Installed App Inventory",
            standardIOS: "Not exposed by public iOS APIs; use Companion Forensics CLI on a local backup.",
            supervisedMDM: "Supported via MDM `InstalledApplicationList` query."
        ),
        AppManagementCapability(
            id: "profiles_certs",
            feature: "Configuration Profiles & Enterprise Certs",
            standardIOS: "Guided manual audit in Settings + Companion Forensics inspection.",
            supervisedMDM: "Full programmatic enumeration via MDM `ProfileList`."
        ),
        AppManagementCapability(
            id: "dns_firewall",
            feature: "Local DNS / Network Filtering",
            standardIOS: "Supported via local `NEPacketTunnelProvider` (NetworkExtension entitlement).",
            supervisedMDM: "Enhanced with per-app attribution via `NEDNSProxyProvider`."
        )
    ]
}
