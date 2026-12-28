# Feasibility & Architecture Plan — iPhone Guardian

This document establishes the technical feasibility, Apple platform boundaries, modular software architecture, and privacy/security model for **iPhone Guardian**.

---

## 1. Platform Feasibility Matrix

iOS enforces strict app sandboxing, Mandatory Access Control (MAC), and code signing. Before building features, each requirement is classified into one of three execution tiers:

| Capability | Tier 1: Standard App Store iOS App | Tier 2: Special Apple Entitlements / Supervised MDM | Tier 3: Companion Desktop Forensics CLI |
| :--- | :--- | :--- | :--- |
| **CPU, Memory, Storage, Battery, Thermal Telemetry** | **Supported** via `Mach` (`host_processor_info` / `task_info`), `ProcessInfo`, `UIDevice`, `FileManager`. | N/A | Optional historical log extraction from `sysdiagnose`. |
| **Network Speed & Latency Probing** | **Supported** via `NWPathMonitor` + lightweight local/DNS latency checks. | N/A | N/A |
| **Outbound Domain Logging & Local Blocking** | Not possible without entitlements. | **Supported** via `NetworkExtension` (`NEPacketTunnelProvider` local loopback VPN or `NEDNSProxyProvider` / `NEDNSSettingsManager`). | Historical DNS/network artifact inspection (`nettop`, `mDNSResponder`, `DataUsage.sqlite` in backups). |
| **Per-App Network Attribution** | Not exposed by public iOS APIs. | Partial via `NEDNSProxyProvider` (Supervised devices only; includes `auditToken` / bundle ID). | **Supported** via `DataUsage.sqlite` and `netusage.sqlite` inside iOS backups. |
| **Installed App Inventory & Silent App Installation** | **Blocked by sandbox** (no public API to list all installed apps or install apps silently). | **Supported** only on **Supervised devices enrolled in MDM** (`InstalledApplicationList`, `InstallApplication` MDM commands). | **Supported (Read-Only)** via backup `Manifest.plist` / `Info.plist` app inventory. |
| **Configuration Profiles, VPN & Custom Keyboards Audit** | **Partial:** Can detect active proxy settings (`CFNetworkCopySystemProxySettings`), active VPN interface (`utun`/`ipsec`), and enabled third-party keyboards (`UITextInputMode.activeInputModes`). Guided checklist for Settings verification. | Full profile enumeration requires MDM (`ProfileList`). | **Supported** via backup/sysdiagnose `.mobileconfig` and profile database inspection. |
| **Jailbreak / Root / Tampering Detection** | **Supported (Heuristic):** Filesystem path probes, sandbox escape write test, `dyld` loaded image inspection, suspicious URL schemes, debugger (`sysctl` `P_TRACED`) check. | N/A | Deep filesystem & crash-log anomaly detection. |
| **Malware / Spyware / Keylogger Detection** | **Risk-based on-device:** Third-party keyboard audit (keylogger vector), MITM proxy/cert warnings, iOS version patch status, IOC domain matching via `NetworkExtension`. | `NetworkExtension` blocks C2/tracker domains in real time. | **Supported (Deep IOC Scan):** Scans backups & `sysdiagnose` logs against STIX2/JSON IOC lists (domains, processes, crash logs, SMS/Safari artifacts — similar to MVT). |

---

## 2. System Architecture

```mermaid
flowchart TD
    subgraph iOS["iOS Application (SwiftUI + iOS 17+)"]
        UI["GuardianUI\n(Dashboard, Network, Integrity, Privacy, Score)"]
        Core["GuardianCore\n(Models, ScoringEngine, EncryptedStore)"]
        Perf["PerformanceMonitor\n(CPU, RAM, Thermal, Battery, Storage, Alerts)"]
        Net["NetworkShield\n(IOCMatcher, RuleEngine, FlowStore)"]
        Integ["IntegrityChecker\n(Jailbreak, Dyld, Debugger, Keyboard, Proxy)"]
        Priv["PrivacyAudit\n(Permission Audit, Profile/MDM Checklist)"]
    end

    subgraph Ext["PacketTunnelExtension (NetworkExtension)"]
        Tunnel["NEPacketTunnelProvider\n(Local DNS/Packet Inspector & Blocker)"]
    end

    subgraph Shared["App Group Encrypted Container"]
        Store["AES-GCM Encrypted Logs & Blocklists\n(Zero External Telemetry)"]
    end

    subgraph Desktop["Companion Forensics CLI (macOS / Linux)"]
        Scanner["guardian_forensics\n(Backup & sysdiagnose IOC Scanner)"]
    end

    UI --> Core
    UI --> Perf
    UI --> Net
    UI --> Integ
    UI --> Priv

    Perf --> Core
    Net --> Core
    Integ --> Core
    Priv --> Core

    Net <--> Shared
    Tunnel <--> Shared
    Scanner -. "Offline USB Backup / sysdiagnose" .-> iOS
```

---

## 3. Modular Swift Package Design (`Packages/GuardianKit`)

All business logic and SwiftUI components live inside a single local Swift Package (`GuardianKit`) with strict module boundaries so every non-UI engine is independently testable:

1. **`GuardianCore`**
   - Shared domain models (`SecurityScore`, `RiskFinding`, `Severity`, `RemediationStep`).
   - `SecurityScoreCalculator`: Deterministic weighted scoring engine (Integrity 35%, Network 25%, Privacy 25%, Performance 15%) producing a 0–100 score and prioritized remediation list.
   - `EncryptedLocalStore`: On-device AES-256-GCM storage backed by `CryptoKit` and `FileProtectionType.complete`, with an in-memory implementation for unit tests and SwiftUI previews.

2. **`PerformanceMonitor`**
   - `SystemMetricsCollector`: Samples CPU usage, memory footprint/pressure, disk space, battery level/state, thermal state, and network reachability.
   - `AnomalyDetector`: Tracks rolling time-series snapshots and emits alerts when sustained CPU load, thermal throttling (`serious`/`critical`), memory pressure, or rapid battery drain crosses configurable thresholds.
   - Includes `MockMetricsCollector` for deterministic tests and Simulator previews.

3. **`NetworkShield`**
   - `IOCDatabase`: Bundled + user-extensible local threat intelligence (tracker, adware, phishing, spyware/C2 domain lists) with fast suffix/subdomain matching.
   - `TrafficAnalyzer`: Evaluates DNS queries and outbound flow metadata, computes bytes transferred, detects abnormal background data bursts, and classifies domains (`allowed`, `blocked`, `suspicious`, `malicious`).
   - `TunnelBridge`: Shared App Group IPC contract between the main app and `PacketTunnelExtension`.

4. **`IntegrityChecker`**
   - `DeviceIntegrityScanner`: Runs modular `IntegrityCheck` probes:
     - `JailbreakFileProbe`: Checks for known jailbreak paths (Cydia, Sileo, Zebra, `apt`, `bash`, `sshd`, `/private/jb`).
     - `SandboxWriteProbe`: Verifies the app cannot write outside its sandbox container.
     - `DylibInjectionProbe`: Inspects `_dyld_image_count` / `_dyld_get_image_name` for unexpected dynamic libraries (`Substrate`, `Substitute`, `Frida`, `cycript`).
     - `DebuggerProbe`: Uses `sysctl` (`KERN_PROC_PID`) to detect attached debuggers (`P_TRACED`).
     - `ProxyAndVPNProbe`: Inspects system proxy configuration for potential HTTP/HTTPS MITM proxies.
     - `KeyboardRiskProbe`: Detects active third-party keyboards (potential keylogger risk vectors).
     - `OSVersionProbe`: Flags outdated iOS versions missing recent security patches.

5. **`PrivacyAudit`**
   - `PrivacyAuditManager`: Manages permission status checks (Camera, Microphone, Photos, Contacts, Location, Local Network, App Tracking Transparency) and a guided manual verification checklist for iOS Settings items inaccessible to APIs (Configuration Profiles, Enterprise Certificates, Lockdown Mode, Stolen Device Protection).
   - `AppManagementCapability`: Explicitly models Standard iOS vs. Supervised/MDM capabilities so users clearly understand what requires Apple Configurator / MDM.

6. **`GuardianUI`**
   - SwiftUI views organized into a 5-tab architecture:
     1. **Overview** — Unified Security & Privacy Score ring, active alerts, quick scan action, and prioritized remediation cards.
     2. **Performance** — Live gauges + historical trend charts (Swift Charts) for CPU, memory, thermal, battery, and storage.
     3. **Network** — Local VPN/DNS shield toggle, live domain log, blocked/suspicious filter, and custom blocklist manager.
     4. **Integrity** — One-tap compromise scan with per-probe pass/warn/fail results and explanations.
     5. **Privacy** — Permission audit list, third-party keyboard & profile checklist, and MDM/Companion Forensics guide.

---

## 4. Security & Privacy Model

- **Local-Only Architecture:** No analytics SDKs, no crash reporters, no remote API calls required for core operation.
- **Data at Rest:** Sensitive logs and audit history are encrypted with AES-256-GCM (`CryptoKit`) using a 256-bit key stored in the iOS Keychain (`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`).
- **NetworkExtension Privacy:** `PacketTunnelExtension` inspects DNS/connection metadata locally on-device and forwards permitted traffic directly without routing through any third-party VPN server.
- **Transparency:** Every finding includes a plain-language explanation of *what was detected*, *why it matters*, and *exact iOS Settings steps to remediate*.
