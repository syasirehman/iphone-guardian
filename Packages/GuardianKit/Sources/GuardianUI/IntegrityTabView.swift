import SwiftUI
import IntegrityChecker

public struct IntegrityTabView: View {
    @ObservedObject var viewModel: GuardianViewModel

    public init(viewModel: GuardianViewModel) {
        self.viewModel = viewModel
    }

    public var body: some View {
        NavigationStack {
            List {
                Section("On-Device Compromise & Tampering Checks") {
                    ForEach(viewModel.integrityResults) { result in
                        VStack(alignment: .leading, spacing: 6) {
                            HStack {
                                Image(systemName: iconName(for: result.status))
                                    .foregroundStyle(iconColor(for: result.status))
                                Text(result.title)
                                    .font(.headline)
                            }
                            Text(result.detail)
                                .font(.subheadline)
                                .foregroundStyle(.secondary)
                        }
                        .padding(.vertical, 4)
                    }
                }

                Section("Deep Spyware / Forensics Scanning") {
                    VStack(alignment: .leading, spacing: 6) {
                        Text("Companion Desktop Forensics CLI")
                            .font(.headline)
                        Text("Because iOS sandboxes apps from reading system logs or other apps' containers, run the bundled `guardian_forensics` CLI on macOS/Linux against a local iPhone backup or `sysdiagnose` archive for deep spyware & persistence IOC scans.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    .padding(.vertical, 4)
                }
            }
            .navigationTitle("Device Integrity")
            .toolbar {
                ToolbarItem(placement: .primaryAction) {
                    Button("Re-Scan") {
                        viewModel.refreshAll()
                    }
                }
            }
        }
    }

    private func iconName(for status: IntegrityCheckStatus) -> String {
        switch status {
        case .passed: return "checkmark.shield.fill"
        case .warning: return "exclamationmark.triangle.fill"
        case .failed: return "xmark.octagon.fill"
        case .unavailable: return "questionmark.circle"
        }
    }

    private func iconColor(for status: IntegrityCheckStatus) -> Color {
        switch status {
        case .passed: return .green
        case .warning: return .orange
        case .failed: return .red
        case .unavailable: return .secondary
        }
    }
}
