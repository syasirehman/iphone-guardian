import SwiftUI

/// Root 5-tab navigation shell for iPhone Guardian.
public struct GuardianRootView: View {
    @StateObject private var viewModel: GuardianViewModel

    public init(viewModel: GuardianViewModel = GuardianViewModel()) {
        _viewModel = StateObject(wrappedValue: viewModel)
    }

    public var body: some View {
        TabView {
            OverviewTabView(viewModel: viewModel)
                .tabItem {
                    Label("Overview", systemImage: "shield.checkered")
                }

            PerformanceTabView(viewModel: viewModel)
                .tabItem {
                    Label("Performance", systemImage: "gauge.with.dots.needle.67percent")
                }

            NetworkShieldTabView(viewModel: viewModel)
                .tabItem {
                    Label("Network", systemImage: "network.badge.shield.half.filled")
                }

            IntegrityTabView(viewModel: viewModel)
                .tabItem {
                    Label("Integrity", systemImage: "lock.iphone")
                }

            PrivacyAuditTabView(viewModel: viewModel)
                .tabItem {
                    Label("Privacy", systemImage: "hand.raised.fill")
                }
        }
    }
}

#Preview {
    GuardianRootView(viewModel: .preview)
}
