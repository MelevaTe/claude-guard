import Foundation
import Network
import SystemConfiguration

final class RootNetworkObserver {
    private let monitor = NWPathMonitor()
    private var store: SCDynamicStore?
    private var fingerprint: String?
    private let changed: (String) -> Void

    private static func isRoutingChange(_ key: String) -> Bool {
        guard key.hasPrefix("State:/Network/Interface/") else { return true }
        let components = key.split(separator: "/")
        guard components.count == 5 else { return true }
        let interface = components[3]
        // Packet capture, peer-to-peer AirDrop and continuity traffic do not
        // change the default Internet path.
        return !["pktap", "iptap", "awdl", "llw", "ap"].contains { prefix in
            interface.hasPrefix(prefix) && interface.dropFirst(prefix.count).first?.isNumber == true
        }
    }

    init(changed: @escaping (String) -> Void) {
        self.changed = changed
        monitor.pathUpdateHandler = { [weak self] path in
            let next = "\(path.status)-" + Set(path.availableInterfaces.map(\.name)).sorted().joined(separator: ",")
            if let old = self?.fingerprint, old != next { self?.changed("NWPath: " + next) }
            self?.fingerprint = next
        }
        monitor.start(queue: DispatchQueue(label: "guard.root-network"))
        var context = SCDynamicStoreContext(version: 0, info: Unmanaged.passUnretained(self).toOpaque(), retain: nil, release: nil, copyDescription: nil)
        store = SCDynamicStoreCreate(nil, "ClaudeGuardRoot" as CFString, { _, keys, info in
            guard let info else { return }
            let paths = (keys as? [String] ?? []).filter(RootNetworkObserver.isRoutingChange)
            guard !paths.isEmpty else { return }
            Unmanaged<RootNetworkObserver>.fromOpaque(info).takeUnretainedValue().changed(paths.joined(separator: ", "))
        }, &context)
        if let store {
            SCDynamicStoreSetNotificationKeys(store, nil, [
                "State:/Network/Global/IPv4", "State:/Network/Global/IPv6", "State:/Network/Global/DNS",
                "State:/Network/Interface/.*/IPv4", "State:/Network/Interface/.*/IPv6", "State:/Network/Interface/.*/Link", "State:/Network/Interface/.*/AirPort"
            ] as CFArray)
            SCDynamicStoreSetDispatchQueue(store, DispatchQueue(label: "guard.root-dynamic-store"))
        }
    }
    deinit {
        monitor.cancel()
        if let store { SCDynamicStoreSetDispatchQueue(store, nil) }
    }
}
