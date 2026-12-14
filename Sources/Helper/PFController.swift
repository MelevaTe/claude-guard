import Foundation
import CryptoKit

final class PFController {
    private let pf = "/sbin/pfctl"
    private let rootURL: URL
    private let directory: URL
    private let rulesURL = URL(fileURLWithPath: "/etc/pf.anchors/" + FirewallRules.anchor)
    private let run: (String, [String], Bool) throws -> String
    private let saveState: (PersistentFirewall) throws -> Void
    private var expectedRules = ""

    init(rootURL: URL = URL(fileURLWithPath: "/etc/pf.conf"), directory: URL = RootDisk.directory,
         run: @escaping (String, [String], Bool) throws -> String = RootCommand.run,
         saveState: @escaping (PersistentFirewall) throws -> Void = { try RootDisk.save($0, to: RootDisk.stateURL) }) {
        self.rootURL = rootURL
        self.directory = directory
        self.run = run
        self.saveState = saveState
    }

    @discardableResult
    private func command(_ executable: String, _ arguments: [String], acceptFailure: Bool = false) throws -> String {
        try run(executable, arguments, acceptFailure)
    }

    func installLocked(pin: HappPin, state: inout PersistentFirewall) throws {
        let rules = try FirewallRules.make(pin: pin, allowTunnel: false)
        let original = try String(contentsOf: rootURL, encoding: .utf8)
        let changed = try FirewallRules.install(in: original, rulesPath: rulesURL.path)
        let backup = directory.appendingPathComponent("pf.conf.before-ClaudeGuard")
        if !FileManager.default.fileExists(atPath: backup.path) { try RootDisk.write(Data(original.utf8), to: backup) }
        // Parse the exact anchor before attaching it to the live ruleset.
        try persistLocked(rules)
        try loadLive(rules)
        let candidate = directory.appendingPathComponent("pf.conf.candidate")
        try RootDisk.write(Data(changed.utf8), to: candidate)
        _ = try command(pf, ["-n", "-f", candidate.path])
        let current = try command(pf, ["-s", "rules"])
        let preserved = FirewallRules.removeLiveAttachment(current)
        let normalization = preserved.components(separatedBy: .newlines).filter { $0.hasPrefix("scrub") || $0.hasPrefix("no scrub") }
        let filtering = preserved.components(separatedBy: .newlines).filter { !$0.hasPrefix("scrub") && !$0.hasPrefix("no scrub") }
        let live = normalization.joined(separator: "\n") + "\nanchor \"\(FirewallRules.anchor)\" quick\n" + filtering.joined(separator: "\n")
        let liveURL = directory.appendingPathComponent("root-filter.candidate")
        try RootDisk.write(Data(live.utf8), to: liveURL)
        _ = try command(pf, ["-n", "-R", "-f", liveURL.path])
        try RootDisk.write(Data(changed.utf8), to: rootURL, mode: 0o644)
        // Partial pfctl loads must not contain 'load anchor': on macOS that
        // empties the anchor even with -O/-R. Persist it only for full boot loads.
        // Preserve live NAT, redirection, queues, and nested Apple anchors.
        let options = directory.appendingPathComponent("guard-options")
        try RootDisk.write(Data("set state-policy if-bound\n".utf8), to: options)
        _ = try command(pf, ["-O", "-f", options.path])
        _ = try command(pf, ["-R", "-f", liveURL.path])
        let bootID = try command("/usr/sbin/sysctl", ["-n", "kern.bootsessionuuid"]).trimmingCharacters(in: .whitespacesAndNewlines)
        let references = try command(pf, ["-s", "References"], acceptFailure: true)
        let existing = state.pfToken.map { references.contains($0) } ?? false
        if state.bootID != bootID || !existing {
            let output = try command(pf, ["-E"])
            let expression = try NSRegularExpression(pattern: "Token\\s*:\\s*([0-9]+)", options: .caseInsensitive)
            guard let match = expression.firstMatch(in: output, range: NSRange(output.startIndex..., in: output)),
                  let range = Range(match.range(at: 1), in: output) else {
                throw FirewallFailure.command("Firewall не вернул токен активации")
            }
            state.pfToken = String(output[range]); state.bootID = bootID
            try saveState(state)
        }
        // Remove states that predate the interface-bound policy. Otherwise a floating
        // state could authorize physical-interface traffic after the tunnel disappears.
        _ = try command(pf, ["-F", "states"])
        guard try verified() else { throw FirewallFailure.command("Не удалось подтвердить правила firewall") }
    }

    func setAccess(pin: HappPin, allowed: Bool) throws {
        if !allowed {
            try loadLive(FirewallRules.make(pin: pin, allowTunnel: false))
            _ = try command(pf, ["-F", "states"])
        } else {
            // The boot configuration points only at the locked rules. A reload
            // must never grant access to an interface verified before the reload.
            try persistLocked(FirewallRules.make(pin: pin, allowTunnel: false))
            try loadLive(FirewallRules.make(pin: pin, allowTunnel: true))
        }
        guard try verified() else { throw FirewallFailure.command("Правила firewall изменились") }
    }

    private func persistLocked(_ rules: String) throws {
        try RootDisk.write(Data(rules.utf8), to: rulesURL, mode: 0o644)
    }

    private func loadLive(_ rules: String) throws {
        let candidate = directory.appendingPathComponent("anchor.candidate")
        try RootDisk.write(Data(rules.utf8), to: candidate)
        defer { try? FileManager.default.removeItem(at: candidate) }
        _ = try command(pf, ["-n", "-a", FirewallRules.anchor, "-f", candidate.path])
        _ = try command(pf, ["-a", FirewallRules.anchor, "-f", candidate.path])
        expectedRules = try command(pf, ["-a", FirewallRules.anchor, "-s", "rules"])
        guard expectedRules.contains("block drop out quick all") else {
            throw FirewallFailure.command("Отсутствует запрещающее правило firewall")
        }
    }

    func diagnostics() -> String {
        [("info", ["-s", "info"]), ("root", ["-s", "rules"]),
         ("anchor", ["-a", FirewallRules.anchor, "-s", "rules"]),
         ("interfaces", ["-v", "-s", "Interfaces"]), ("references", ["-s", "References"])]
            .map { name, args in name + ":\n" + ((try? command(pf, args)) ?? "unavailable") }
            .joined(separator: "\n")
    }

    func verified() throws -> Bool {
        guard !expectedRules.isEmpty else { return false }
        let info = try command(pf, ["-s", "info"])
        let root = try command(pf, ["-s", "rules"])
        let actual = try command(pf, ["-a", FirewallRules.anchor, "-s", "rules"])
        let firstFilter = root.components(separatedBy: .newlines).first {
            !$0.trimmingCharacters(in: .whitespaces).isEmpty && !$0.hasPrefix("scrub") && !$0.hasPrefix("no scrub")
        } ?? ""
        let interfaces = try command(pf, ["-v", "-s", "Interfaces"])
        let unsafeSkip = interfaces.components(separatedBy: .newlines).contains {
            $0.contains("(skip)") && !$0.trimmingCharacters(in: .whitespaces).hasPrefix("lo0")
        }
        let confirmed = !unsafeSkip && info.contains("Status: Enabled")
            && firstFilter.hasPrefix("anchor \"\(FirewallRules.anchor)\"")
            && SHA256.hash(data: Data(actual.utf8)) == SHA256.hash(data: Data(expectedRules.utf8))
        if !confirmed {
            try? RootDisk.write(Data(diagnostics().utf8), to: directory.appendingPathComponent("verification-failure.txt"))
            throw FirewallFailure.command("Проверка firewall: enabled=\(info.contains("Status: Enabled")), skip=\(unsafeSkip), first=\(firstFilter.prefix(120)), rules=\(actual == expectedRules)")
        }
        return true
    }

    func disable(state: inout PersistentFirewall, endingTrial: GuardTrialEnd = .manual,
                 now: () -> Date = Date.init) throws {
        let original = try String(contentsOf: rootURL, encoding: .utf8)
        let restored = try FirewallRules.removeManagedBlocks(original)
        let current = try command(pf, ["-s", "rules"])
        let active = FirewallRules.removeLiveAttachment(current)
        let changesLive = active != current
        let changesBoot = restored != original
        let resetPolicy = original.contains("\(FirewallRules.begin)\nset state-policy if-bound\n\(FirewallRules.end)")
            && !restored.split(whereSeparator: \.isNewline).contains {
                $0.trimmingCharacters(in: .whitespaces).hasPrefix("set state-policy")
            }
        let previous = state
        var disabled = previous
        func persistDisabled() throws {
            disabled = previous.disabled(endingTrial: endingTrial, at: now())
            try saveState(disabled)
        }
        if changesLive || changesBoot {
            // Separate scratch paths avoid overwriting candidates from another process.
            let scratch = directory.appendingPathComponent("pf-removal-" + UUID().uuidString)
            defer { try? FileManager.default.removeItem(at: scratch) }
            let candidate = scratch.appendingPathComponent("boot")
            let liveURL = scratch.appendingPathComponent("filter")
            let rollbackURL = scratch.appendingPathComponent("filter-before")
            let options = scratch.appendingPathComponent("options")
            let rollbackOptions = scratch.appendingPathComponent("options-before")
            try RootDisk.write(Data(restored.utf8), to: candidate)
            _ = try command(pf, ["-n", "-f", candidate.path])
            if changesLive {
                try RootDisk.write(Data(active.utf8), to: liveURL)
                try RootDisk.write(Data(current.utf8), to: rollbackURL)
                _ = try command(pf, ["-n", "-R", "-f", liveURL.path])
                _ = try command(pf, ["-n", "-R", "-f", rollbackURL.path])
            }
            if resetPolicy {
                try RootDisk.write(Data("set state-policy floating\n".utf8), to: options)
                try RootDisk.write(Data("set state-policy if-bound\n".utf8), to: rollbackOptions)
                _ = try command(pf, ["-n", "-O", "-f", options.path])
                _ = try command(pf, ["-n", "-O", "-f", rollbackOptions.path])
            }
            // Leave our anchor intact. Detaching it makes it inert and allows the
            // previous root filter to be restored without rebuilding the anchor.
            try FirewallRules.commitRemoval {
                if changesLive { _ = try command(pf, ["-R", "-f", liveURL.path]) }
                if resetPolicy { _ = try command(pf, ["-O", "-f", options.path]) }
            } persist: {
                if changesBoot { try RootDisk.write(Data(restored.utf8), to: rootURL, mode: 0o644) }
                do { try persistDisabled() }
                catch let stateError {
                    if changesBoot {
                        do { try RootDisk.write(Data(original.utf8), to: rootURL, mode: 0o644) }
                        catch {
                            throw FirewallFailure.command("Не удалось сохранить выключенное состояние: \(stateError.localizedDescription). "
                                + "Не удалось восстановить загрузочные правила: \(error.localizedDescription)")
                        }
                    }
                    throw stateError
                }
            } restoreLive: {
                try restoreLiveRemoval(filter: changesLive ? rollbackURL : nil,
                                       policy: resetPolicy ? rollbackOptions : nil)
            }
        } else {
            try persistDisabled()
        }
        if let token = state.pfToken { _ = try command(pf, ["-X", token], acceptFailure: true) }
        state = disabled
        expectedRules = ""
    }

    private func restoreLiveRemoval(filter: URL?, policy: URL?) throws {
        var problems: [String] = []
        if let policy {
            do { try command(pf, ["-O", "-f", policy.path]) }
            catch { problems.append("Политика состояний PF — \(error.localizedDescription)") }
        }
        if let filter {
            do {
                try command(pf, ["-R", "-f", filter.path])
                // While the anchor was detached, connections could acquire
                // states that predate the restored guard rules.
                try command(pf, ["-F", "states"])
            } catch {
                problems.append("Фильтр или таблица состояний PF — \(error.localizedDescription)")
            }
        }
        if !problems.isEmpty { throw FirewallFailure.command(problems.joined(separator: ". ")) }
    }
}
