import Foundation
import Darwin

enum PFOperationLock {
    static func withLock<T>(at url: URL, _ operation: () throws -> T) throws -> T {
        let fd = open(url.path, O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW, 0o600)
        guard fd >= 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
        defer { close(fd) }
        var metadata = stat()
        guard fstat(fd, &metadata) == 0, metadata.st_uid == geteuid(),
              metadata.st_mode & S_IFMT == S_IFREG else { throw POSIXError(.EPERM) }
        while flock(fd, LOCK_EX) != 0 {
            if errno != EINTR { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
        }
        // Closing the descriptor releases the lock, including on process exit.
        return try operation()
    }
}

enum FirewallRules {
    static let anchor = "com.melevate.ClaudeGuard"
    static let begin = "# BEGIN ClaudeGuard"
    static let end = "# END ClaudeGuard"
    static let probes = [
        (family: "inet", host: "1.0.0.1", label: "cg-probe-v4"),
        (family: "inet6", host: "2606:4700:4700::1001", label: "cg-probe-v6")
    ]

    static func nonTunnelDefaultInterfaces(in routes: String) -> Set<String> {
        Set(routes.split(whereSeparator: \.isNewline).compactMap { line in
            let fields = line.split(whereSeparator: \.isWhitespace)
            guard fields.count >= 4, fields[0] == "default",
                  fields[2].contains("U"), !fields[2].contains("R"), !fields[2].contains("B") else { return nil }
            let name = fields[3]
            guard !name.hasPrefix("utun"), name != "lo0" else { return nil }
            return String(name)
        })
    }

    static func isNumericAddress(_ address: String) -> Bool {
        var v4 = in_addr()
        var v6 = in6_addr()
        return address.withCString { inet_pton(AF_INET, $0, &v4) == 1 || inet_pton(AF_INET6, $0, &v6) == 1 }
    }

    static func validate(_ pin: HappPin) throws {
        guard pin.isUsable, pin.peers.count <= 32,
              pin.tunnelInterface.range(of: "^utun[0-9]{1,5}$", options: .regularExpression) != nil,
              pin.peers.allSatisfy({ isNumericAddress($0.host) && !$0.isLoopback && $0.port == 443 }) else {
            throw FirewallFailure.invalidPin
        }
    }

    static func make(pin: HappPin, allowTunnel: Bool) throws -> String {
        try validate(pin)
        var rules = ["# ClaudeGuard: no floating states or direct fallback"]
        if !allowTunnel {
            // Only the root health-check service may use HAPP's local proxy while locked.
            rules += [
                "pass out quick on lo0 inet proto tcp to 127.0.0.1 port { 10808, 10809 } user 0 flags any no state",
                "block drop out quick on lo0 inet proto tcp to 127.0.0.1 port { 10808, 10809 }",
                "block drop out quick on lo0 inet6 proto tcp to ::1 port { 10808, 10809 }"
            ]
        }
        rules += [
            "pass out quick on lo0 all no state",
            "pass out quick inet proto udp from any port 68 to any port 67 no state",
            "pass out quick inet6 proto udp from any port 546 to ff02::1:2 port 547 no state",
            "pass out quick inet6 proto icmp6 to { fe80::/10, ff02::/16 } icmp6-type { 133, 135, 136 } no state"
        ]
        for peer in pin.peers.sorted(by: { $0.host < $1.host }) {
            rules.append("pass out quick \(peer.host.contains(":") ? "inet6" : "inet") proto tcp to \(peer.host) port \(peer.port) user 0 flags any no state")
        }
        if allowTunnel { rules.append("pass out quick on \(pin.tunnelInterface) all no state") }
        // These rules match a subset of the final deny rule. The counters let
        // diagnostics distinguish a PF drop from an ordinary connection timeout.
        for probe in probes {
            rules.append("block drop out quick \(probe.family) proto tcp to \(probe.host) port 443 label \"\(probe.label)\"")
        }
        rules.append("block drop out quick all")
        return rules.joined(separator: "\n") + "\n"
    }

    static func removeManagedBlocks(_ source: String) throws -> String {
        let beginCount = source.components(separatedBy: begin).count - 1
        let endCount = source.components(separatedBy: end).count - 1
        guard beginCount == endCount, beginCount <= 2 else { throw FirewallFailure.unknownRootRules }
        var output = [String]()
        var skipping = false
        for line in source.components(separatedBy: "\n") {
            if line == begin { guard !skipping else { throw FirewallFailure.unknownRootRules }; skipping = true; continue }
            if line == end { guard skipping else { throw FirewallFailure.unknownRootRules }; skipping = false; continue }
            if !skipping { output.append(line) }
        }
        guard !skipping else { throw FirewallFailure.unknownRootRules }
        return output.joined(separator: "\n")
    }

    static func removeLiveAttachment(_ source: String) -> String {
        source.components(separatedBy: .newlines).filter {
            !$0.hasPrefix("anchor \"\(anchor)\"") && !$0.hasPrefix("load anchor \"\(anchor)\"")
        }.joined(separator: "\n")
    }

    /// Run only after both candidate rulesets and the rollback filter have been checked.
    static func commitRemoval(applyLive: () throws -> Void, persist: () throws -> Void,
                              restoreLive: () throws -> Void) throws {
        do {
            try applyLive()
            try persist()
        } catch let removalError {
            do { try restoreLive() }
            catch {
                throw FirewallFailure.command("Не удалось снять правила PF: \(removalError.localizedDescription). "
                    + "Не удалось восстановить действующие правила: \(error.localizedDescription)")
            }
            throw removalError
        }
    }

    static func install(in source: String, rulesPath: String) throws -> String {
        let original = try removeManagedBlocks(source)
        // Support the actual, inspected macOS default. Refuse unknown custom rules instead of replacing them.
        let active = original.components(separatedBy: .newlines)
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty && !$0.hasPrefix("#") }
        let expected = ["scrub-anchor \"com.apple/*\"", "nat-anchor \"com.apple/*\"",
                        "rdr-anchor \"com.apple/*\"", "dummynet-anchor \"com.apple/*\"",
                        "anchor \"com.apple/*\"", "load anchor \"com.apple\" from \"/etc/pf.anchors/com.apple\""]
        guard active == expected, rulesPath == "/etc/pf.anchors/com.melevate.ClaudeGuard" else {
            throw FirewallFailure.unknownRootRules
        }
        let option = "\(begin)\nset state-policy if-bound\n\(end)\n"
        let attachment = "\(begin)\nanchor \"\(anchor)\" quick\nload anchor \"\(anchor)\" from \"\(rulesPath)\"\n\(end)\n"
        let needle = "anchor \"com.apple/*\"\n"
        // Do not match scrub-anchor/nat-anchor suffixes.
        guard let range = original.range(of: "\n" + needle) else { throw FirewallFailure.unknownRootRules }
        var body = original
        body.insert(contentsOf: attachment, at: body.index(after: range.lowerBound))
        return option + body
    }
}

enum FirewallFailure: LocalizedError {
    case invalidPin
    case unknownRootRules
    case command(String)
    case process(exitCode: Int32, message: String)
    var errorDescription: String? {
        switch self {
        case .invalidPin: return "Не удалось безопасно закрепить сервер HAPP"
        case .unknownRootRules: return "Обнаружены нестандартные правила firewall. Автоматическая настройка остановлена"
        case let .command(message): return message
        case let .process(_, message): return message
        }
    }
}

enum FirewallMode: String, Codable { case off, checking, allowed, locked, error }

enum FirewallActivity: String, Codable {
    case waitingForNetwork, waitingForHapp, reconnectingHapp
    case checkingCountry = "checkingGermany"
    case retryingCountry = "retryingGermany"
}

enum FirewallRecoveryIssue: String, Codable {
    case networkUnavailable, happUnavailable, countryUnconfirmed, systemRequestFailed, networkPolicyViolation

    var message: String {
        switch self {
        case .networkUnavailable: return "Сеть недоступна"
        case .happUnavailable: return "Сеть есть, HAPP не отвечает"
        case .countryUnconfirmed: return "Туннель HAPP есть, страна не подтверждена"
        case .systemRequestFailed: return "Страна подтверждена, системная проверка не прошла"
        case .networkPolicyViolation: return "Сетевая проверка обнаружила нарушение. Доступ заблокирован."
        }
    }

    var event: String { "recovery_" + rawValue }
}

struct FirewallStatus: Codable {
    var mode: FirewallMode
    var enabled: Bool
    var reason: String
    var country: String?
    var checkedAt: Date?
    var rulesVerified: Bool
    var activity: FirewallActivity? = nil
    var selectedCountry: String? = nil
    var needsServerApproval: Bool? = nil
    var recentEvents: [GuardNotice]? = nil
    var networkChecks: [NetworkCheck]? = nil
    var trialDeadline: Date? = nil
    var recoveryIssue: FirewallRecoveryIssue? = nil
    var helperRevision: Int? = nil
    var recentIncidents: [GuardIncident]? = nil
    var needsCountryReview: Bool? = nil
    var serverApproval: HappApprovalCandidate? = nil
    var lastTrialSummary: GuardTrialSummary? = nil

    func confirmationIssue(expectedCountry: String, now: Date) -> String? {
        guard mode == .allowed || mode == .locked else { return nil }
        guard enabled, rulesVerified else { return "Не удалось подтвердить правила защиты" }
        guard mode == .allowed else { return nil }
        guard country == expectedCountry else { return "Выбранная страна выхода не подтверждена" }
        guard HealthTiming.mayKeepVerifiedSession(checkedAt: checkedAt, now: now,
                                                  sameSession: true, allowed: true) else {
            return "Подтверждение страны выхода истекло или недоступно"
        }
        return nil
    }
}

struct GuardNotice: Codable, Equatable {
    let date: Date
    let message: String
}


enum NetworkCheckOutcome: String, Codable, Sendable {
    case confirmed, violation, timedOut, unavailable, notApplicable, inconclusive
}

struct NetworkCheck: Codable, Sendable {
    let title: String
    let result: String
    var outcome: NetworkCheckOutcome? = nil

    static func systemExit(country: String?, expected: String) -> NetworkCheck {
        let title = "Системный выход"
        guard let country else {
            return NetworkCheck(title: title, result: "Ответ не подтвердил страну", outcome: .inconclusive)
        }
        if country == expected {
            return NetworkCheck(title: title, result: "Подтверждено · \(CountryCatalog.name(country))", outcome: .confirmed)
        }
        return NetworkCheck(title: title, result: "Обнаружена страна \(CountryCatalog.name(country))", outcome: .violation)
    }

    static func violation(in results: [NetworkCheck]) -> NetworkCheck? {
        results.first { $0.outcome == .violation }
    }
}
