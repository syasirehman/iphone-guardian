import Foundation
import GuardianCore
#if canImport(Darwin)
import Darwin
import MachO
#endif
#if canImport(CFNetwork)
import CFNetwork
#endif
#if canImport(UIKit)
import UIKit
#endif

/// Live iOS/macOS environment implementation for on-device integrity heuristics.
public struct LiveIntegrityEnvironment: IntegrityEnvironment, Sendable {
    public init() {}

    public func fileExists(atPath path: String) -> Bool {
        FileManager.default.fileExists(atPath: path)
    }

    public func canWriteOutsideSandbox() -> Bool {
        #if targetEnvironment(simulator) || os(macOS)
        return false
        #else
        let probePath = "/private/guardian_sandbox_probe_\(UUID().uuidString)"
        do {
            try "probe".write(toFile: probePath, atomically: true, encoding: .utf8)
            try? FileManager.default.removeItem(atPath: probePath)
            return true
        } catch {
            return false
        }
        #endif
    }

    public func loadedDylibPaths() -> [String] {
        #if canImport(Darwin)
        var paths: [String] = []
        let count = _dyld_image_count()
        for index in 0..<count {
            if let cName = _dyld_get_image_name(index) {
                paths.append(String(cString: cName))
            }
        }
        return paths
        #else
        return []
        #endif
    }

    public func isDebuggerAttached() -> Bool {
        #if canImport(Darwin)
        var info = kinfo_proc()
        var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid()]
        var size = MemoryLayout<kinfo_proc>.stride
        let result = sysctl(&mib, UInt32(mib.count), &info, &size, nil, 0)
        guard result == 0 else { return false }
        return (info.kp_proc.p_flag & P_TRACED) != 0
        #else
        return false
        #endif
    }

    public func activeProxyHost() -> String? {
        #if canImport(CFNetwork)
        guard let settings = CFNetworkCopySystemProxySettings()?.takeRetainedValue() as? [String: Any] else {
            return nil
        }
        if let host = settings["HTTPProxy"] as? String, !host.isEmpty {
            return host
        }
        if let host = settings["HTTPSProxy"] as? String, !host.isEmpty {
            return host
        }
        return nil
        #else
        return nil
        #endif
    }

    public func thirdPartyKeyboardIdentifiers() -> [String] {
        #if os(iOS) && canImport(UIKit)
        // Standard Apple keyboards use primaryLanguage or com.apple.* identifiers; extensions expose bundle IDs.
        let modes = UITextInputMode.activeInputModes
        return modes.compactMap { mode in
            let identifier = mode.value(forKey: "identifier") as? String ?? ""
            guard !identifier.isEmpty,
                  !identifier.hasPrefix("com.apple."),
                  identifier.contains(".") else {
                return nil
            }
            return identifier
        }
        #else
        return []
        #endif
    }

    public func osMajorVersion() -> Int {
        ProcessInfo.processInfo.operatingSystemVersion.majorVersion
    }

    public func isSimulator() -> Bool {
        #if targetEnvironment(simulator)
        return true
        #else
        return false
        #endif
    }
}

/// Runs modular on-device jailbreak, tampering, keylogger-risk, MITM proxy, and patch-level checks.
public struct DeviceIntegrityScanner: Sendable {
    public static let knownJailbreakPaths: [String] = [
        "/Applications/Cydia.app",
        "/Applications/Sileo.app",
        "/Applications/Zebra.app",
        "/Library/MobileSubstrate/MobileSubstrate.dylib",
        "/usr/sbin/sshd",
        "/usr/bin/sshd",
        "/etc/apt",
        "/private/var/lib/apt/",
        "/private/var/jb",
        "/var/jb"
    ]

    public static let suspiciousDylibKeywords: [String] = [
        "mobilesubstrate",
        "substrate",
        "substitute",
        "libhooker",
        "frida",
        "cycript",
        "ssl-kill-switch"
    ]

    public let environment: IntegrityEnvironment
    public let minimumRecommendedOSMajor: Int

    public init(
        environment: IntegrityEnvironment = LiveIntegrityEnvironment(),
        minimumRecommendedOSMajor: Int = 17
    ) {
        self.environment = environment
        self.minimumRecommendedOSMajor = minimumRecommendedOSMajor
    }

    public func runFullScan() -> [IntegrityCheckResult] {
        [
            checkJailbreakArtifacts(),
            checkSandboxIntegrity(),
            checkDylibInjection(),
            checkDebuggerAttachment(),
            checkNetworkProxy(),
            checkThirdPartyKeyboards(),
            checkOSVersion()
        ]
    }

    public func findings(from results: [IntegrityCheckResult]) -> [RiskFinding] {
        results.compactMap { $0.toRiskFinding() }
    }

    private func checkJailbreakArtifacts() -> IntegrityCheckResult {
        let matched = Self.knownJailbreakPaths.filter { environment.fileExists(atPath: $0) }
        if matched.isEmpty {
            return IntegrityCheckResult(
                id: "jailbreak_paths",
                title: "Jailbreak Filesystem Artifacts",
                status: .passed,
                detail: "No known jailbreak files or package managers detected."
            )
        }
        return IntegrityCheckResult(
            id: "jailbreak_paths",
            title: "Jailbreak Artifacts Detected",
            status: .failed,
            detail: "Found suspicious system paths: \(matched.joined(separator: ", ")). Your device may be jailbroken or rooted.",
            severity: .critical,
            remediation: [
                RemediationStep(order: 1, instruction: "Back up essential personal data and perform a full DFU restore via Finder/iTunes to restore clean iOS system integrity."),
                RemediationStep(order: 2, instruction: "Change Apple ID and sensitive banking passwords from another trusted device.")
            ]
        )
    }

    private func checkSandboxIntegrity() -> IntegrityCheckResult {
        if environment.canWriteOutsideSandbox() {
            return IntegrityCheckResult(
                id: "sandbox_write",
                title: "App Sandbox Boundary Compromised",
                status: .failed,
                detail: "The app was able to write outside its iOS sandbox container—a strong indicator of root/jailbreak modification.",
                severity: .critical,
                remediation: [
                    RemediationStep(order: 1, instruction: "Restore iOS to factory firmware via a trusted computer.")
                ]
            )
        }
        return IntegrityCheckResult(
            id: "sandbox_write",
            title: "iOS Sandbox Integrity",
            status: .passed,
            detail: "Filesystem sandbox restrictions are enforced as expected."
        )
    }

    private func checkDylibInjection() -> IntegrityCheckResult {
        let loaded = environment.loadedDylibPaths()
        let suspicious = loaded.filter { path in
            let lower = path.lowercased()
            return Self.suspiciousDylibKeywords.contains { lower.contains($0) }
        }
        if suspicious.isEmpty {
            return IntegrityCheckResult(
                id: "dylib_injection",
                title: "Dynamic Library Injection",
                status: .passed,
                detail: "No unauthorized hooking or instrumentation libraries detected in process memory."
            )
        }
        return IntegrityCheckResult(
            id: "dylib_injection",
            title: "Suspicious Injected Libraries Found",
            status: .failed,
            detail: "Detected runtime hooking libraries: \(suspicious.joined(separator: ", ")).",
            severity: .critical,
            remediation: [
                RemediationStep(order: 1, instruction: "Treat the device as compromised and restore clean iOS via a trusted computer.")
            ]
        )
    }

    private func checkDebuggerAttachment() -> IntegrityCheckResult {
        if environment.isDebuggerAttached() && !environment.isSimulator() {
            return IntegrityCheckResult(
                id: "debugger_probe",
                title: "Active Debugger Detected",
                status: .warning,
                detail: "A debugger or instrumentation process is attached to this app.",
                severity: .medium,
                remediation: [
                    RemediationStep(order: 1, instruction: "If you are not actively developing this app in Xcode, disconnect any USB cables and restart your iPhone.")
                ]
            )
        }
        return IntegrityCheckResult(
            id: "debugger_probe",
            title: "Runtime Tampering / Debugger",
            status: .passed,
            detail: "No unexpected runtime debugger attached."
        )
    }

    private func checkNetworkProxy() -> IntegrityCheckResult {
        if let proxyHost = environment.activeProxyHost() {
            return IntegrityCheckResult(
                id: "network_proxy",
                title: "HTTP/HTTPS Proxy Configured (\(proxyHost))",
                status: .warning,
                detail: "An active network proxy can intercept or inspect unencrypted or MITM-signed traffic.",
                severity: .high,
                remediation: [
                    RemediationStep(order: 1, instruction: "Verify whether this proxy is expected (e.g., corporate Wi-Fi). If unknown, set Configure Proxy to Off.", settingsPath: "Settings > Wi-Fi > (i) > Configure Proxy"),
                    RemediationStep(order: 2, instruction: "Check for untrusted root certificates.", settingsPath: "Settings > General > About > Certificate Trust Settings")
                ]
            )
        }
        return IntegrityCheckResult(
            id: "network_proxy",
            title: "MITM Proxy Configuration",
            status: .passed,
            detail: "No system HTTP/HTTPS proxy is currently intercepting traffic."
        )
    }

    private func checkThirdPartyKeyboards() -> IntegrityCheckResult {
        let keyboards = environment.thirdPartyKeyboardIdentifiers()
        if keyboards.isEmpty {
            return IntegrityCheckResult(
                id: "keyboards_audit",
                title: "Keylogger Risk (Third-Party Keyboards)",
                status: .passed,
                detail: "No third-party keyboard extensions detected in active input modes."
            )
        }
        return IntegrityCheckResult(
            id: "keyboards_audit",
            title: "Third-Party Keyboards Detected (\(keyboards.count))",
            status: .warning,
            detail: "Third-party keyboards with 'Allow Full Access' can transmit everything you type (the primary keylogger vector on stock iOS): \(keyboards.joined(separator: ", ")).",
            severity: .high,
            remediation: [
                RemediationStep(order: 1, instruction: "Remove untrusted keyboards or disable 'Allow Full Access'.", settingsPath: "Settings > General > Keyboard > Keyboards")
            ]
        )
    }

    private func checkOSVersion() -> IntegrityCheckResult {
        let major = environment.osMajorVersion()
        if major < minimumRecommendedOSMajor {
            return IntegrityCheckResult(
                id: "os_version",
                title: "Outdated iOS Version (iOS \(major))",
                status: .warning,
                detail: "Older iOS releases lack critical kernel and WebKit security patches exploited by spyware.",
                severity: .high,
                remediation: [
                    RemediationStep(order: 1, instruction: "Install the latest iOS security update.", settingsPath: "Settings > General > Software Update")
                ]
            )
        }
        return IntegrityCheckResult(
            id: "os_version",
            title: "iOS Security Patch Baseline",
            status: .passed,
            detail: "Running modern OS major version (\(major)). Keep Rapid Security Responses enabled."
        )
    }
}
