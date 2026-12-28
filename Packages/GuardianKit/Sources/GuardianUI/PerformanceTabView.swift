import SwiftUI
import Charts
import PerformanceMonitor

public struct PerformanceTabView: View {
    @ObservedObject var viewModel: GuardianViewModel

    public init(viewModel: GuardianViewModel) {
        self.viewModel = viewModel
    }

    public var body: some View {
        let current = viewModel.latestPerformance

        NavigationStack {
            List {
                Section("Live Telemetry") {
                    metricRow("CPU Load", value: "\(Int(current.cpuUsage * 100))%", icon: "cpu")
                    metricRow(
                        "Memory",
                        value: "\(Int(current.memoryUsedMB)) / \(Int(current.memoryTotalMB)) MB",
                        icon: "memorychip"
                    )
                    metricRow(
                        "Storage",
                        value: String(format: "%.1f / %.0f GB", current.storageUsedGB, current.storageTotalGB),
                        icon: "internaldrive"
                    )
                    metricRow(
                        "Battery",
                        value: "\(Int(max(0, current.batteryLevel) * 100))% (\(current.batteryState.rawValue.capitalized))",
                        icon: "battery.75percent"
                    )
                    metricRow("Thermal State", value: current.thermalLevel.displayName, icon: "thermometer.medium")
                    if let latency = current.latencyMs {
                        metricRow("Network Latency", value: String(format: "%.1f ms", latency), icon: "wifi")
                    }
                }

                Section("CPU Usage Trend") {
                    Chart(viewModel.performanceHistory) { sample in
                        LineMark(
                            x: .value("Time", sample.timestamp),
                            y: .value("CPU %", sample.cpuUsage * 100)
                        )
                        .foregroundStyle(.blue)
                        .interpolationMethod(.catmullRom)

                        AreaMark(
                            x: .value("Time", sample.timestamp),
                            y: .value("CPU %", sample.cpuUsage * 100)
                        )
                        .foregroundStyle(.blue.opacity(0.15))
                        .interpolationMethod(.catmullRom)
                    }
                    .chartYScale(domain: 0...100)
                    .frame(height: 180)
                    .padding(.vertical, 6)
                }
            }
            .navigationTitle("Performance")
            .toolbar {
                ToolbarItem(placement: .primaryAction) {
                    Button("Sample") {
                        viewModel.refreshAll()
                    }
                }
            }
        }
    }

    private func metricRow(_ title: String, value: String, icon: String) -> some View {
        HStack {
            Label(title, systemImage: icon)
            Spacer()
            Text(value)
                .font(.subheadline.monospacedDigit())
                .foregroundStyle(.secondary)
        }
    }
}
