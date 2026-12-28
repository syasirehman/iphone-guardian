import SwiftUI
import NetworkShield

public struct NetworkShieldTabView: View {
    @ObservedObject var viewModel: GuardianViewModel
    @State private var domainInput: String = ""
    @State private var filterSuspiciousOnly: Bool = false

    public init(viewModel: GuardianViewModel) {
        self.viewModel = viewModel
    }

    private var visibleEvents: [NetworkFlowEvent] {
        if filterSuspiciousOnly {
            return viewModel.networkEvents.filter { $0.disposition != .allowed }
        }
        return viewModel.networkEvents
    }

    public var body: some View {
        NavigationStack {
            List {
                Section("Local On-Device Shield") {
                    Toggle("Block Trackers & Suspicious Domains", isOn: $viewModel.localBlockingEnabled)
                        .onChange(of: viewModel.localBlockingEnabled) { _, _ in
                            viewModel.recalculateScore()
                        }
                    Toggle("Show Blocked / Suspicious Only", isOn: $filterSuspiciousOnly)
                    Text("Uses Apple NetworkExtension locally. No traffic is routed to third-party VPN servers.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }

                Section("Test / Block a Domain") {
                    HStack {
                        TextField("e.g. tracker.doubleclick.net", text: $domainInput)
                            .autocorrectionDisabled()
                            #if os(iOS)
                            .textInputAutocapitalization(.never)
                            #endif
                        Button("Inspect") {
                            guard !domainInput.isEmpty else { return }
                            viewModel.simulateDomainQuery(domainInput, isBackground: true)
                            domainInput = ""
                        }
                        .buttonStyle(.borderedProminent)
                    }
                }

                Section("Recent Outbound Domains (\(visibleEvents.count))") {
                    ForEach(visibleEvents) { event in
                        VStack(alignment: .leading, spacing: 4) {
                            HStack {
                                Text(event.domain)
                                    .font(.subheadline.monospaced().weight(.medium))
                                Spacer()
                                Text(event.disposition.displayName)
                                    .font(.caption2.bold())
                                    .padding(.horizontal, 6)
                                    .padding(.vertical, 2)
                                    .background(badgeColor(event.disposition).opacity(0.16))
                                    .foregroundStyle(badgeColor(event.disposition))
                                    .clipShape(Capsule())
                            }
                            if let note = event.note {
                                Text(note)
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            HStack(spacing: 12) {
                                Text("↑ \(event.bytesSent) B")
                                Text("↓ \(event.bytesReceived) B")
                                if event.isBackgroundTransfer {
                                    Text("Background")
                                        .foregroundStyle(.orange)
                                }
                            }
                            .font(.caption2.monospacedDigit())
                            .foregroundStyle(.secondary)
                        }
                        .swipeActions {
                            Button(viewModel.customBlockedDomains.contains(event.domain) ? "Unblock" : "Block") {
                                viewModel.toggleBlockDomain(event.domain)
                            }
                            .tint(.red)
                        }
                    }
                }
            }
            .navigationTitle("Network Shield")
        }
    }

    private func badgeColor(_ disposition: ThreatDisposition) -> Color {
        switch disposition {
        case .allowed: return .green
        case .blocked: return .blue
        case .suspicious: return .orange
        case .malicious: return .red
        }
    }
}
