import SwiftUI
import PrivacyAudit

public struct PrivacyAuditTabView: View {
    @ObservedObject var viewModel: GuardianViewModel

    public init(viewModel: GuardianViewModel) {
        self.viewModel = viewModel
    }

    public var body: some View {
        NavigationStack {
            List {
                Section("Permissions, Profiles & Keyboards Checklist") {
                    ForEach(viewModel.privacyChecklist) { item in
                        VStack(alignment: .leading, spacing: 6) {
                            HStack {
                                Text(item.title)
                                    .font(.headline)
                                Spacer()
                                statusBadge(item.state)
                            }
                            Text(item.subtitle)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            Text(item.settingsPath)
                                .font(.caption2.monospaced())
                                .foregroundStyle(.blue)

                            HStack(spacing: 12) {
                                Button("Verified Safe") {
                                    viewModel.updatePrivacyItem(id: item.id, state: .verifiedSafe)
                                }
                                .buttonStyle(.bordered)
                                .tint(.green)

                                Button("Flag Risk") {
                                    viewModel.updatePrivacyItem(id: item.id, state: .actionNeeded)
                                }
                                .buttonStyle(.bordered)
                                .tint(.orange)
                            }
                            .font(.caption)
                            .padding(.top, 2)
                        }
                        .padding(.vertical, 4)
                    }
                }

                Section("App Management: Standard iOS vs. Supervised / MDM") {
                    ForEach(AppManagementCapability.matrix) { row in
                        VStack(alignment: .leading, spacing: 4) {
                            Text(row.feature)
                                .font(.subheadline.bold())
                            Text("Standard iOS: \(row.standardIOS)")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            Text("Supervised / MDM: \(row.supervisedMDM)")
                                .font(.caption)
                                .foregroundStyle(.blue)
                        }
                        .padding(.vertical, 2)
                    }
                }
            }
            .navigationTitle("Privacy & Apps")
        }
    }

    @ViewBuilder
    private func statusBadge(_ state: AuditCheckState) -> some View {
        switch state {
        case .unreviewed:
            Text("Pending")
                .font(.caption2.bold())
                .foregroundStyle(.secondary)
        case .verifiedSafe:
            Label("Safe", systemImage: "checkmark.circle.fill")
                .font(.caption2.bold())
                .foregroundStyle(.green)
        case .actionNeeded:
            Label("Action Needed", systemImage: "exclamationmark.circle.fill")
                .font(.caption2.bold())
                .foregroundStyle(.orange)
        }
    }
}
