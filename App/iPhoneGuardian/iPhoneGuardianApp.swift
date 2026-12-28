import SwiftUI
import GuardianUI
#if canImport(UIKit)
import UIKit
#endif

@main
struct iPhoneGuardianApp: App {
    init() {
        #if os(iOS) && canImport(UIKit)
        UIDevice.current.isBatteryMonitoringEnabled = true
        #endif
    }

    var body: some Scene {
        WindowGroup {
            GuardianRootView()
        }
    }
}
