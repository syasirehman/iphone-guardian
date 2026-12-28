import Foundation
import NetworkExtension
import NetworkShield

/// Local on-device Packet Tunnel Provider for DNS/connection monitoring and local tracker/IOC blocking.
/// Traffic is evaluated locally against `TrafficAnalyzer`; nothing is forwarded to a third-party VPN server.
final class GuardianPacketTunnelProvider: NEPacketTunnelProvider {
    private let analyzer = TrafficAnalyzer(iocDatabase: .defaultBundled, blockingEnabled: true)

    override func startTunnel(
        options: [String: NSObject]?,
        completionHandler: @escaping (Error?) -> Void
    ) {
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        let ipv4Settings = NEIPv4Settings(addresses: ["198.18.0.1"], subnetMasks: ["255.255.255.0"])
        ipv4Settings.includedRoutes = []
        settings.ipv4Settings = ipv4Settings

        let dnsSettings = NEDNSSettings(servers: ["198.18.0.2"])
        dnsSettings.matchDomains = [""]
        settings.dnsSettings = dnsSettings

        setTunnelNetworkSettings(settings) { error in
            if let error {
                completionHandler(error)
                return
            }
            self.beginPacketReadLoop()
            completionHandler(nil)
        }
    }

    override func stopTunnel(
        with reason: NEProviderStopReason,
        completionHandler: @escaping () -> Void
    ) {
        completionHandler()
    }

    private func beginPacketReadLoop() {
        packetFlow.readPackets { [weak self] packets, protocols in
            guard let self else { return }
            // Milestone 3 will parse raw IPv4/IPv6 + UDP/53 DNS payloads, classify queried domains via
            // `self.analyzer.inspect(domain:)`, return NXDOMAIN for blocked domains, and persist
            // encrypted flow summaries to the shared App Group container.
            _ = (packets, protocols, self.analyzer)
            self.beginPacketReadLoop()
        }
    }
}
