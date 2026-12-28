import SwiftUI
import GuardianCore

public struct OverviewTabView: View {
    @ObservedObject var viewModel: GuardianViewModel

    public init(viewModel: GuardianViewModel) {
        self.viewModel = viewModel
    }

    private var scoreColor: Color {
        switch viewModel.scoreReport.overallScore {
        case 90...100: return .green
        case 75..<90: return .blue
        case 50..<75: return .orange
        default: return .red
        }
    }

    public var body: some View {
        NavigationStack {
            List {
                Section {
                    VStack(spacing: 12) {
                        ZStack {
                            Circle()
                                .stroke(scoreColor.opacity(0.2), lineWidth: 16)
                            Circle()
                                .trim(from: 0, to: Double(viewModel.scoreReport.overallScore) / 100.0)
                                .stroke(scoreColor, style: StrokeStyle(lineWidth: 16, lineCap: .round))
                                .rotationEffect(.degrees(-90))
                                .animation(.easeInOut(duration: 0.4), value: viewModel.scoreReport.overallScore)
                            VStack(spacing: 2) {
                                Text("\(viewModel.scoreReport.overallScore)")
                                    .font(.system(size: 44, weight: .bold, design: .rounded))
                                Text(viewModel.scoreReport.grade)
                                    .font(.subheadline.weight(.semibold))
                                    .foregroundStyle(scoreColor)
                            }
                        }
                        .frame(width: 150, height: 150)
                        .padding(.top, 8)

                        Text("100% On-Device Analysis • Zero External Telemetry")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 8)
                }

                Section("Category Breakdown") {
                    ForEach(SecurityCategory.allCases, id: \.self) { category in
                        let value = viewModel.scoreReport.categoryScores[category] ?? 100
                        HStack {
                            Text(category.displayName)
                            Spacer()
                            Text("\(value)/100")
                                .font(.subheadline.monospacedDigit().weight(.semibold))
                                .foregroundStyle(value >= 80 ? .green : (value >= 60 ? .orange : .red))
                        }
                    }
                }

                Section("Active Findings & Remediation") {
                    if viewModel.scoreReport.findings.isEmpty {
                        Label("No active security or privacy alerts detected.", systemImage: "checkmark.seal.fill")
                            .foregroundStyle(.green)
                    } else {
                        ForEach(viewModel.scoreReport.findings) { finding in
                            VStack(alignment: .leading, spacing: 6) {
                                HStack {
                                    Text(finding.title)
                                        .font(.headline)
                                    Spacer()
                                    Text(finding.severity.rawValue.uppercased())
                                        .font(.caption2.bold())
                                        .padding(.horizontal, 6)
                                        .padding(.vertical, 2)
                                        .background(severityColor(finding.severity).opacity(0.18))
                                        .foregroundStyle(severityColor(finding.severity))
                                        .clipShape(Capsule())
                                }
                                Text(finding.summary)
                                    .font(.subheadline)
                                    .foregroundStyle(.secondary)

                                ForEach(finding.remediation) { step in
                                    VStack(alignment: .leading, spacing: 2) {
                                        Text("\(step.order). \(step.instruction)")
                                            .font(.caption)
                                        if let path = step.settingsPath {
                                            Text(path)
                                                .font(.caption2.monospaced())
                                                .foregroundStyle(.blue)
                                        }
                                    }
                                }
                            }
                            .padding(.vertical, 4)
                        }
                    }
                }
            }
            .navigationTitle("iPhone Guardian")
            .toolbar {
                ToolbarItem(placement: .primaryAction) {
                    Button {
                        viewModel.refreshAll()
                    } label: {
                        Label("Scan Now", systemImage: "arrow.clockwise")
                    }
                }
            }
        }
    }

    private func severityColor(_ severity: Severity) -> Color {
        switch severity {
        case .info: return .blue
        case .low: return .teal
        case .medium: return .orange
        case .high, .critical: return .red
        }
    }
}
