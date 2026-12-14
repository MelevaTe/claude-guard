import Foundation

protocol FirewallOperating {
    func installLocked(pin: HappPin, state: inout PersistentFirewall) throws
    func setAccess(pin: HappPin, allowed: Bool) throws
    func verified() throws -> Bool
    func disable(state: inout PersistentFirewall, endingTrial: GuardTrialEnd, now: () -> Date) throws
    func diagnostics() -> String
}

extension PFController: FirewallOperating {}

protocol FirewallEnvironment {
    var now: Date { get }
    var firewall: any FirewallOperating { get }
    var installationExists: Bool { get }
    var bootRulesAreUnmanaged: Bool { get }
    func loadState() throws -> PersistentFirewall
    func saveState(_ state: PersistentFirewall) throws
    func withPFOperation<T>(_ operation: () throws -> T) throws -> T
    func selectedServer() throws -> String
    func selectedServerName(serverID: String) -> String?
    func capture(permitNoConnections: Bool, includeConnecting: Bool) throws -> HappPin
    func approvalPin() throws -> HappPin
    func verifyCountry(_ expected: String) async throws
    func command(_ executable: String, _ arguments: [String]) throws -> String
    func connectHapp() -> Bool
    func ensureHappConnected()
    func launchRecovery(_ trial: UUID, seconds: TimeInterval) throws
    func checkNetwork(tunnel: String, expected: String) async -> [NetworkCheck]
    func systemExit(expected: String) async -> NetworkCheck
}

struct LiveFirewallEnvironment: FirewallEnvironment {
    let installation: HelperInstallation
    let firewall: any FirewallOperating = PFController()
    var now: Date { Date() }
    var installationExists: Bool { FileManager.default.fileExists(atPath: RootDisk.installationURL.path) }
    var bootRulesAreUnmanaged: Bool {
        guard let config = try? String(contentsOfFile: "/etc/pf.conf", encoding: .utf8) else { return false }
        return !config.contains(FirewallRules.begin)
    }

    private var home: URL { URL(fileURLWithPath: installation.home) }

    func loadState() throws -> PersistentFirewall { try RootDisk.load(PersistentFirewall.self, from: RootDisk.stateURL) }
    func saveState(_ state: PersistentFirewall) throws { try RootDisk.save(state, to: RootDisk.stateURL) }
    func withPFOperation<T>(_ operation: () throws -> T) throws -> T { try RootDisk.withPFOperation(operation) }

    func selectedServer() throws -> String { try HappMonitor.selectedServer(home: home) }
    func selectedServerName(serverID: String) -> String? { HappMonitor.selectedServerName(home: home, serverID: serverID) }
    func capture(permitNoConnections: Bool, includeConnecting: Bool) throws -> HappPin {
        try HappMonitor.capturePin(home: home, permitNoConnections: permitNoConnections, includeConnecting: includeConnecting)
    }
    func approvalPin() throws -> HappPin { try HappMonitor.approvalPin(home: home) }
    func verifyCountry(_ expected: String) async throws { _ = try await HappMonitor.verifyCountry(expected) }
    func command(_ executable: String, _ arguments: [String]) throws -> String {
        try HappMonitor.command(executable, arguments)
    }

    func connectHapp() -> Bool { RootInstaller.connectHapp(installation) }
    func ensureHappConnected() { RootInstaller.ensureHappConnected(installation) }

    func launchRecovery(_ trial: UUID, seconds: TimeInterval) throws {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: FirewallConstants.helperPath)
        process.arguments = ["--recover-after", String(Int(seconds)), "--trial", trial.uuidString]
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        try process.run()
        let ready = RootDisk.directory.appendingPathComponent("recovery-\(trial.uuidString).ready")
        for _ in 0..<100 {
            if FileManager.default.fileExists(atPath: ready.path) { return }
            guard process.isRunning else { throw FirewallFailure.command("Процесс восстановления не запустился") }
            Thread.sleep(forTimeInterval: 0.01)
        }
        throw FirewallFailure.command("Восстановление не подтвердило готовность")
    }

    func checkNetwork(tunnel: String, expected: String) async -> [NetworkCheck] {
        await NetworkSelfCheck.run(tunnel: tunnel, expectedCountry: expected)
    }

    func systemExit(expected: String) async -> NetworkCheck {
        await Task.detached { NetworkSelfCheck.systemExit(expectedCountry: expected) }.value
    }
}
