# iPhone Guardian

**Privacy-first iPhone Security, Privacy, and Performance Monitoring application** built with modular Swift/SwiftUI, Apple's `NetworkExtension` framework, and an optional companion macOS/desktop forensics CLI for deep backup & `sysdiagnose` inspection.

> **Zero Telemetry Guarantee:** All telemetry, DNS/connection logs, integrity check results, and audit records stay 100% on-device using encrypted local storage (`FileProtectionType.complete` + Keychain-backed AES-GCM). Nothing is ever transmitted to external servers.

---

## Key Capabilities

| Area | Features |
| :--- | :--- |
| **Performance Monitoring** | Real-time CPU load, memory pressure/footprint, storage capacity, battery level & charging state, thermal state, network interface & latency checks, historical trend buffers, and sustained-spike anomaly alerts. |
| **Network & Data Shield** | On-device local VPN / DNS filter (`NEPacketTunnelProvider` & `NEDNSProxyProvider`) to log outbound domains, estimate data volume, flag suspicious/tracker/C2 endpoints against local IOC lists, detect abnormal background bursts, and block domains locally. |
| **Integrity & Compromise Checks** | On-device jailbreak & tampering heuristics (filesystem probes, sandbox write checks, suspicious dylib inspection, URL scheme checks, debugger/ptrace detection), risky third-party keyboard detection, proxy/MITM indicators, and iOS version/patch hygiene. |
| **Privacy & App Audit** | Guided audit for Camera, Microphone, Location, Contacts, Photos, Local Network, and App Tracking permissions; configuration profile / MDM / VPN / custom keyboard risk checklist; clear separation of standard iOS vs. Supervised/MDM app inventory & installation workflows. |
| **Unified Security Score** | Weighted 0–100 **Security & Privacy Score** with plain-language risk explanations and step-by-step remediation instructions. |
| **Companion Forensics CLI** | Optional desktop scanner (`companion/`) that inspects unencrypted iPhone backups and `sysdiagnose` archives for deep spyware/stalkerware indicators, unexpected configuration profiles, and persistence artifacts hidden from sandboxed iOS apps. |

---

## iOS Platform Limitations (Important)

Apple's iOS sandbox intentionally restricts what any App Store app can inspect or modify. **iPhone Guardian** is engineered to be transparent about these boundaries rather than making impossible claims:

1. **No silent app installation or full installed-app enumeration** in a standard App Store app. Managing/installing apps programmatically requires **Apple Device Supervision + MDM** (e.g., Apple Configurator / MDM server).
2. **No kernel-level antivirus or cross-app memory scanning** on non-jailbroken iOS. Third-party apps cannot read other apps' private containers or intercept system-wide keystrokes.
3. **Keylogger & spyware defense is multi-layered:**
   - **On-device:** Audits third-party keyboards (the primary keylogger vector on stock iOS), detects active HTTP/HTTPS proxies, flags jailbreak/injection indicators, and monitors outbound DNS/network traffic via a local `NetworkExtension`.
   - **Companion Desktop CLI:** Inspects `sysdiagnose` logs and local device backups (inspired by Amnesty Tech's MVT) for deeper forensic indicators of compromise (IOCs).

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the complete Feasibility Matrix and Architecture Plan.

---

## Repository Structure

```text
iphone-guardian/
├── docs/
│   ├── ARCHITECTURE.md          # Feasibility matrix, system design, threat model
│   └── ROADMAP.md               # Phased implementation milestones
├── Packages/
│   └── GuardianKit/             # Modular Swift Package (iOS 17+ / macOS 14+)
│       ├── Package.swift
│       ├── Sources/
│       │   ├── GuardianCore/        # Shared models, encrypted local store, scoring engine
│       │   ├── PerformanceMonitor/  # CPU, RAM, battery, thermal, storage, latency & alerts
│       │   ├── NetworkShield/       # Local DNS/VPN filter engine, IOC matcher, blocklists
│       │   ├── IntegrityChecker/    # Jailbreak, dylib, debugger, keyboard & proxy checks
│       │   ├── PrivacyAudit/        # Permission checklist, profile/MDM/app audit workflows
│       │   └── GuardianUI/          # SwiftUI views, charts, score ring, previews & mocks
│       └── Tests/                   # Unit tests for every module
├── App/
│   ├── project.yml                  # XcodeGen spec (iOS App + PacketTunnelExtension)
│   ├── iPhoneGuardian/              # iOS SwiftUI App entry point & entitlements
│   └── PacketTunnelExtension/       # NEPacketTunnelProvider local VPN/DNS monitor
├── companion/
│   ├── guardian_forensics/          # Python companion CLI for backup & sysdiagnose IOC scans
│   └── tests/                       # Unit tests for companion scanner
└── .github/workflows/ci.yml         # CI for companion tests & Swift/iOS builds
```

---

## Getting Started

### 1. iOS App (macOS + Xcode 15.4+ / iOS 17+)

1. Install [XcodeGen](https://github.com/yonaskolb/XcodeGen) (`brew install xcodegen`).
2. Generate the Xcode project:
   ```bash
   cd App
   xcodegen generate
   open iPhoneGuardian.xcodeproj
   ```
3. In Xcode, select your Apple Developer Team for both `iPhoneGuardian` and `PacketTunnelExtension` targets.
   - *Note:* Running the `NetworkExtension` tunnel on a physical device requires a paid Apple Developer account with the `Network Extensions` capability and a shared App Group (`group.com.iphoneguardian.shared`).
   - All UI screens, previews, performance monitors, integrity checks, and privacy audits work out-of-the-box in the iOS Simulator using built-in mock data providers where hardware/VPN APIs are unavailable.

### 2. Swift Package Tests (macOS)

```bash
cd Packages/GuardianKit
swift test
```

### 3. Companion Desktop Forensics CLI (macOS / Linux / Windows)

```bash
cd companion
python3 -m unittest discover -s tests -v
python3 -m guardian_forensics.cli --help
```

Example scan against a `sysdiagnose` directory or unpacked iPhone backup:

```bash
python3 -m guardian_forensics.cli scan /path/to/sysdiagnose_or_backup --output report.json
```

---

## License

Licensed under the [MIT License](LICENSE).
