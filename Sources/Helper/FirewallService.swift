import Foundation
import Security

final class FirewallService: NSObject, NSXPCListenerDelegate, FirewallControl {
    private let installation: HelperInstallation
    private let engine: FirewallEngine
    private var connections = [NSXPCConnection]()

    init(installation: HelperInstallation, engine: FirewallEngine) {
        self.installation = installation; self.engine = engine
    }
    func selectCountry(_ code: String, reply: @escaping (Data) -> Void) { Task { reply(await engine.selectCountry(code)) } }
    func checkNetwork(reply: @escaping (Data) -> Void) { Task { reply(await engine.checkNetwork()) } }
    func diagnostics(reply: @escaping (Data) -> Void) { Task { reply(await engine.diagnostics()) } }
    func status(reply: @escaping (Data) -> Void) { Task { reply(await engine.status()) } }
    func enable(reply: @escaping (Data) -> Void) { Task { reply(await engine.enable()) } }
    func approveHappServer(_ candidateID: String, reply: @escaping (Data) -> Void) {
        Task {
            guard let id = UUID(uuidString: candidateID) else { reply(await engine.status()); return }
            reply(await engine.enable(approvalID: id))
        }
    }
    func testHealthExpiry(reply: @escaping (Data) -> Void) { Task { reply(await engine.testHealthExpiry()) } }
    func testHealthFailure(reply: @escaping (Data) -> Void) { Task { reply(await engine.testHealthFailure()) } }
    func trial45(reply: @escaping (Data) -> Void) { Task { reply(await engine.enable(trial: true, trialSeconds: GuardConstants.trialDuration)) } }
    func trial(reply: @escaping (Data) -> Void) { Task { reply(await engine.enable(trial: true)) } }
    func expireTrial(_ id: String, reply: @escaping (Data) -> Void) { Task { reply(await engine.expireTrial(UUID(uuidString: id))) } }
    func block(reply: @escaping (Data) -> Void) { Task { reply(await engine.block()) } }
    func disable(reply: @escaping (Data) -> Void) { Task { reply(await engine.disable()) } }

    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection connection: NSXPCConnection) -> Bool {
        if connection.effectiveUserIdentifier != 0 {
            guard connection.effectiveUserIdentifier == installation.uid, trusted(connection.processIdentifier) else { return false }
        }
        connection.exportedInterface = NSXPCInterface(with: FirewallControl.self)
        connection.exportedObject = self
        connections.append(connection)
        connection.resume()
        return true
    }

    private func trusted(_ pid: pid_t) -> Bool {
        var code: SecCode?
        var requirement: SecRequirement?
        guard SecCodeCopyGuestWithAttributes(nil, [kSecGuestAttributePid as String: NSNumber(value: pid)] as CFDictionary, [], &code) == errSecSuccess,
              let code,
              SecRequirementCreateWithString(installation.clientRequirement as CFString, [], &requirement) == errSecSuccess else { return false }
        return SecCodeCheckValidity(code, [], requirement) == errSecSuccess
    }
}
