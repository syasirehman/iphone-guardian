# Milestone Roadmap — iPhone Guardian

## Milestone 1: Foundation & Modular Architecture (Current)
- [x] Feasibility & Architecture Plan (`docs/ARCHITECTURE.md`)
- [x] Modular `GuardianKit` Swift Package (`GuardianCore`, `PerformanceMonitor`, `NetworkShield`, `IntegrityChecker`, `PrivacyAudit`, `GuardianUI`)
- [x] Unified Security & Privacy Score calculator with remediation guidance
- [x] Encrypted local storage abstraction (`CryptoKit` AES-GCM)
- [x] iOS SwiftUI app shell + `PacketTunnelExtension` scaffold (`XcodeGen` `project.yml`)
- [x] Companion desktop forensics CLI (`companion/`) for backup & `sysdiagnose` IOC scanning
- [x] Unit tests across Swift modules and Python companion scanner

## Milestone 2: On-Device Performance & Anomaly Engine
- [ ] Persist rolling 24-hour / 7-day metric history in encrypted local SQLite/file store
- [ ] Background refresh (`BGAppRefreshTask`) for periodic battery & thermal trend sampling
- [ ] Configurable alert thresholds and local notifications (`UNUserNotificationCenter`)
- [ ] Exportable anonymized diagnostics report (JSON/CSV)

## Milestone 3: Local NetworkExtension & Threat Intelligence
- [ ] Full DNS wire-format parser inside `PacketTunnelExtension` (UDP/53 & DoH/DoT detection)
- [ ] Local blocklist subscription updater (opt-in user-triggered fetch of open-source lists like StevenBlack / OISD / MVT IOCs)
- [ ] Per-domain allow/block rules synchronized via App Group container
- [ ] Background data-burst heuristic alerts

## Milestone 4: Deep Privacy, MDM & Integrity Hardening
- [ ] Live permission probing for Camera, Microphone, Photos, Contacts, and Location
- [ ] Guided Lockdown Mode, Stolen Device Protection, and Safety Check walkthroughs
- [ ] Optional Supervised/MDM companion profile template for enterprise/family app inventory & managed installation
- [ ] Expanded dylib, certificate pinning, and jailbreak heuristic test suite

## Milestone 5: Companion Desktop Forensics Expansion
- [ ] Support encrypted iOS backups (user-supplied backup password, decrypted locally in memory)
- [ ] Parse `DataUsage.sqlite` and `netusage.sqlite` for per-app cellular/Wi-Fi data attribution
- [ ] Parse `Manifest.plist` / `Info.plist` for complete installed-app & profile inventory
- [ ] STIX2 IOC import (compatible with Amnesty Tech MVT indicator feeds)
- [ ] Native macOS SwiftUI wrapper around the forensics engine
