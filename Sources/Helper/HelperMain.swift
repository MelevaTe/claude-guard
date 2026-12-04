import Foundation
import Darwin

@main
struct HelperMain {
    static func main() {
        do { try run() }
        catch { fputs(error.localizedDescription + "\n", stderr); exit(1) }
    }

    private static func run() throws {
        let arguments = CommandLine.arguments
        if arguments.contains("--inspect-pin") {
            let pin = try HappMonitor.capturePin()
            try FirewallRules.validate(pin)
            print("HAPP pin verified: \(pin.peers.count) peers, \(pin.tunnelInterface)")
            return
        }
        guard geteuid() == 0 else { throw FirewallFailure.command("Служба должна работать от имени администратора") }
        if arguments.contains("--uninstall") { try RootInstaller.uninstall(); return }
        if let index = arguments.firstIndex(of: "--install"), arguments.count > index + 2,
           let uid = UInt32(arguments[index + 2]) {
            try RootInstaller.install(appURL: URL(fileURLWithPath: arguments[index + 1]), uid: uid)
            print("Helper installed")
            return
        }
        if let index = arguments.firstIndex(of: "--recover-after"), arguments.count > index + 1,
           let seconds = Double(arguments[index + 1]), seconds > 0, seconds <= 60,
           let trialIndex = arguments.firstIndex(of: "--trial"), arguments.count > trialIndex + 1,
           let trial = UUID(uuidString: arguments[trialIndex + 1]) {
            // Foundation Process creates a separate process group on macOS. In that
            // case setsid returns EPERM because this child is already its leader.
            let session = setsid()
            guard session >= 0 || (errno == EPERM && getpgrp() == getpid()) else {
                throw FirewallFailure.command("Не удалось отделить процесс восстановления")
            }
            let ready = RootDisk.directory.appendingPathComponent("recovery-\(trial.uuidString).ready")
            try RootDisk.write(Data(String(getpid()).utf8), to: ready)
            Thread.sleep(forTimeInterval: seconds)
            defer { try? FileManager.default.removeItem(at: ready) }
            guard let state = try? RootDisk.load(PersistentFirewall.self, from: RootDisk.stateURL), state.trialID == trial else { return }
            let done = DispatchSemaphore(value: 0)
            let connection = NSXPCConnection(machServiceName: FirewallConstants.service, options: .privileged)
            connection.remoteObjectInterface = NSXPCInterface(with: FirewallControl.self)
            connection.resume()
            (connection.remoteObjectProxyWithErrorHandler { _ in } as? FirewallControl)?.expireTrial(trial.uuidString) { _ in done.signal() }
            _ = done.wait(timeout: .now() + 4)
            connection.invalidate()
            let recovered = try TrialRecovery.expire(trial, withLock: RootDisk.withPFOperation, loadState: {
                try RootDisk.load(PersistentFirewall.self, from: RootDisk.stateURL)
            }, disable: { state in
                try PFController().disable(state: &state)
                GuardJournal().record("trial_ended", "Независимый таймер снял правила Claude Guard",
                                      trial: TrialEvent(id: trial, stage: .watchdog))
            })
            if recovered {
                if let installation = try? RootDisk.load(HelperInstallation.self, from: RootDisk.installationURL) {
                    RootInstaller.ensureHappConnected(installation)
                }
            }
            return
        }
        if arguments.contains("--disable") {
            try RootDisk.withPFOperation {
                _ = try RootDisk.load(HelperInstallation.self, from: RootDisk.installationURL)
                var state = (try? RootDisk.load(PersistentFirewall.self, from: RootDisk.stateURL)) ?? PersistentFirewall()
                let trial = state.trialID.map { TrialEvent(id: $0, stage: .manual) }
                try PFController().disable(state: &state)
                GuardJournal().record(trial == nil ? "disabled" : "trial_ended",
                                      "Правила Claude Guard сняты аварийной командой", trial: trial)
            }
            let status = FirewallStatus(mode: .off, enabled: false, reason: "Защита выключена", rulesVerified: false)
            print(String(decoding: try JSONEncoder().encode(status), as: UTF8.self))
            return
        }
        let installation = try RootDisk.load(HelperInstallation.self, from: RootDisk.installationURL)
        let engine = FirewallEngine(installation: installation)
        let service = try FirewallService(installation: installation, engine: engine)
        let listener = NSXPCListener(machServiceName: FirewallConstants.service)
        listener.delegate = service
        let observer = RootNetworkObserver { detail in Task { await engine.networkChanged(detail) } }
        let power = PowerObserver(engine: engine)
        Task {
            await engine.bootstrap()
            listener.resume()
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 1_000_000_000)
                await engine.tick()
            }
        }
        withExtendedLifetime((service, observer, power)) { dispatchMain() }
    }
}
