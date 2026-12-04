import Foundation

enum GuardConstants {
    static let appID = "com.melevate.ClaudeGuard"
    static let happPort: UInt16 = 10809
    static let trialDuration: TimeInterval = 45
}

struct FirewallCommandNotSent: LocalizedError {
    let message: String
    var errorDescription: String? { message }
}

@MainActor
enum ProtectionCommand {
    static func resolve(send: () async throws -> FirewallStatus,
                        refreshing: () -> Void,
                        readStatus: () async throws -> FirewallStatus) async throws -> FirewallStatus {
        do {
            return try await send()
        } catch let error as FirewallCommandNotSent {
            throw error
        } catch {
            // A lost reply can follow an applied command. Query the service
            // without repeating the mutation.
            refreshing()
            return try await readStatus()
        }
    }
}

struct ProtectionAlerts {
    static let delay: TimeInterval = 30
    private var startedAt: Date?
    private var sent = false

    mutating func observe(_ reason: String?, immediate: Bool = false, now: Date = Date()) -> String? {
        guard let reason else {
            startedAt = nil
            sent = false
            return nil
        }
        if startedAt == nil { startedAt = now }
        guard !sent, immediate || isProlonged(at: now) else { return nil }
        sent = true
        return reason
    }

    func isProlonged(at now: Date = Date()) -> Bool {
        startedAt.map { now.timeIntervalSince($0) >= Self.delay } ?? false
    }
}

struct GuardEvent: Codable {
    let date: Date
    let event: String
    let detail: String
    var trial: TrialEvent? = nil

    private static let messages = [
        "boot_locked": "Служба запустилась. Доступ ждёт проверки",
        "network_event": "Параметры сети изменились",
        "wifi_changed": "Подключение Wi-Fi изменилось",
        "sleep": "Mac переходит в сон",
        "wake": "Mac вышел из сна",
        "route_failed": "Туннель HAPP недоступен",
        "happ_reconnect": "Запрашиваем подключение прежнего сервера HAPP",
        "happ_reconnect_sent": "Система приняла команду подключения HAPP",
        "happ_reconnect_failed": "Не удалось передать команду подключения HAPP",
        "server_changed": "Выбран другой сервер HAPP",
        "entry_changed": "Изменились адреса сервера HAPP",
        "country_selected": "Выбрана новая страна выхода",
        "country_failed": "Проверка страны не прошла",
        "country_expired": "Подтверждение страны истекло",
        "allowed": "Выход через VPN подтверждён",
        "restored": "Доступ через VPN восстановлен",
        "locked": "Интернет заблокирован",
        "disabled": "Защита выключена",
        "trial_started": "Пробный режим запущен",
        "trial_ended": "Пробный режим завершён, защита выключена",
        "firewall_changed": "Правила защиты изменились",
        "error": "Ошибка службы защиты"
    ]

    var notice: GuardNotice? {
        let prefix = "recovery_"
        let issue = event.hasPrefix(prefix)
            ? FirewallRecoveryIssue(rawValue: String(event.dropFirst(prefix.count))) : nil
        return (issue?.message ?? Self.messages[event]).map { GuardNotice(date: date, message: $0) }
    }

    fileprivate var outageReason: String? {
        switch event {
        case "boot_locked": return "Запуск Mac"
        case "sleep", "wake": return "Сон Mac"
        case "wifi_changed": return "Wi-Fi изменился"
        case "network_event", "recovery_networkUnavailable": return "Сеть изменилась"
        case "route_failed", "recovery_happUnavailable": return "HAPP недоступен"
        case "server_changed", "entry_changed": return "Сервер HAPP требует подтверждения"
        case "country_expired": return "Подтверждение страны истекло"
        case "firewall_changed": return "Правила защиты изменились"
        case "locked": return "Интернет заблокирован"
        default: return nil
        }
    }
}

struct TrialEvent: Codable {
    enum Stage: String, Codable {
        case started, admitted, restored, timer, watchdog, manual

        var ending: GuardTrialSummary.Ending? {
            switch self {
            case .timer: return .timer
            case .watchdog: return .watchdog
            case .manual: return .manual
            case .started, .admitted, .restored: return nil
            }
        }
    }

    let id: UUID
    let stage: Stage
}

struct GuardTrialSummary: Codable, Equatable {
    enum Ending: String, Codable {
        case timer, watchdog, manual

        var message: String {
            switch self {
            case .timer: return "Таймер службы снял правила"
            case .watchdog: return "Независимый таймер снял правила"
            case .manual: return "Правила сняты по команде пользователя"
            }
        }
    }

    let startedAt: Date?
    let endedAt: Date
    let admittedAt: Date?
    let restoredAt: Date?
    let ending: Ending

    var duration: Int? { startedAt.map { elapsed(from: $0, to: endedAt) } }

    private func elapsed(from start: Date, to end: Date) -> Int {
        max(0, Int(end.timeIntervalSince(start).rounded()))
    }

    var outcomeLines: [String] {
        var lines = [ending.message]
        if let duration { lines.append("Длительность: \(duration) с") }
        if let admittedAt {
            lines.append(startedAt.map { "Выход подтверждён через \(elapsed(from: $0, to: admittedAt)) с" }
                         ?? "Выход подтверждён")
        } else if startedAt != nil {
            lines.append("Подтверждённый выход за время пробы не зафиксирован")
        }
        if let restoredAt {
            lines.append(startedAt.map { "Доступ восстановлен через \(elapsed(from: $0, to: restoredAt)) с" }
                         ?? "Доступ восстановлен")
        }
        return lines
    }

    static func latest(in events: [GuardEvent]) -> Self? {
        guard let index = events.lastIndex(where: { $0.trial?.stage.ending != nil }),
              let trial = events[index].trial, let ending = trial.stage.ending else { return nil }
        let history = events[..<index].filter { $0.trial?.id == trial.id }
        let started = history.first { $0.trial?.stage == .started }
        let admitted = history.first { $0.trial?.stage == .admitted || $0.trial?.stage == .restored }
        let restored = history.last { $0.trial?.stage == .restored }
        return Self(startedAt: started?.date, endedAt: events[index].date, admittedAt: admitted?.date,
                    restoredAt: restored?.date, ending: ending)
    }
}

enum GuardPublicReport {
    // Take typed, allowlisted values only. Raw diagnostic output never enters this report.
    static func make(appVersion: String, status: FirewallStatus) -> String {
        let mode: String
        switch status.mode {
        case .off: mode = "Выключена"
        case .checking: mode = "Идёт проверка"
        case .allowed: mode = "Выход подтверждён"
        case .locked: mode = "Доступ заблокирован"
        case .error: mode = "Ошибка проверки защиты"
        }
        var report = ["Claude Guard \(appVersion)", "Защита: \(mode)"]
        if let revision = status.helperRevision { report.append("Ревизия службы: \(revision)") }
        if let trial = status.lastTrial { report += ["", "Последняя проба"] + trial.outcomeLines }
        return report.joined(separator: "\n")
    }
}

struct GuardIncident: Codable, Equatable, Identifiable {
    let date: Date
    var title: String
    var summary: String? = nil
    var duration: Int? = nil
    var events: [GuardNotice] = []
    var id: Date { date }

    static func group(_ journal: [GuardEvent]) -> [GuardIncident] {
        var result: [GuardIncident] = []
        var current: GuardIncident?

        for event in journal {
            guard let notice = event.notice else { continue }
            if let reason = event.outageReason {
                if current == nil { current = GuardIncident(date: event.date, title: reason) }
                if event.event == "wifi_changed",
                   current?.title == "Сеть изменилась" || current?.title == "Интернет заблокирован" {
                    current?.title = reason
                }
                current?.events.append(notice)
            } else if event.event == "restored", var incident = current {
                let country = event.detail.split(separator: ";", maxSplits: 1).first?.split(separator: " ").last.map(String.init)
                incident.summary = country.flatMap { CountryCatalog.codes.contains($0) ? $0 : nil }.map {
                    "HAPP восстановился → Страна подтверждена: " + CountryCatalog.name($0)
                } ?? notice.message
                incident.duration = max(0, Int(event.date.timeIntervalSince(incident.date).rounded()))
                incident.events.append(notice)
                result.append(incident)
                current = nil
            } else if ["allowed", "disabled", "trial_started", "trial_ended"].contains(event.event) {
                if var incident = current {
                    incident.summary = notice.message
                    incident.events.append(notice)
                    result.append(incident)
                    current = nil
                } else {
                    result.append(GuardIncident(date: notice.date, title: notice.message))
                }
            } else if current != nil {
                current?.events.append(notice)
            } else if event.event != "country_failed" {
                result.append(GuardIncident(date: notice.date, title: notice.message))
            }
        }
        if var incident = current {
            if let last = incident.events.last, last.message != incident.title { incident.summary = last.message }
            result.append(incident)
        }
        return Array(result.reversed().prefix(6))
    }
}

struct Peer: Codable, Hashable, Sendable {
    let host: String
    let port: UInt16

    init(host: String, port: UInt16) {
        self.host = host.lowercased().replacingOccurrences(of: "::ffff:", with: "")
        self.port = port
    }

    var isLoopback: Bool { host == "127.0.0.1" || host == "::1" }
}

struct HappPin: Codable, Equatable, Sendable {
    let serverID: String
    let processID: Int32
    let processBirth: UInt64
    let peers: Set<Peer>
    let tunnelInterface: String

    var isUsable: Bool {
        !serverID.isEmpty && processID > 0 && processBirth > 0 && !peers.isEmpty
            && peers.allSatisfy { !$0.isLoopback && $0.port > 0 }
            && tunnelInterface.hasPrefix("utun")
    }
}

struct HappApprovalCandidate: Codable, Equatable {
    let id: UUID
    let serverChanged: Bool
    let peerCount: Int
    let serverName: String?
}

struct PendingHappApproval {
    let pin: HappPin
    let candidate: HappApprovalCandidate
    let expiresAt: Date

    init?(observed: HappPin, approved: HappPin, now: Date, serverName: String? = nil) {
        guard (try? FirewallRules.validate(observed)) != nil else { return nil }
        let serverChanged = approved.serverID != observed.serverID
        if serverChanged {
            // HAPP can change the selection before its previous core exits.
            guard approved.processID != observed.processID || approved.processBirth != observed.processBirth else { return nil }
        } else {
            guard !observed.peers.isSubset(of: approved.peers) else { return nil }
        }
        pin = observed
        candidate = HappApprovalCandidate(id: UUID(), serverChanged: serverChanged,
                                          peerCount: observed.peers.count, serverName: serverName)
        expiresAt = now.addingTimeInterval(60)
    }

    func matches(id: UUID, observed: HappPin, now: Date) -> Bool {
        id == candidate.id && now < expiresAt && observed == pin
    }
}

extension HappPin {
    /// Automatic recovery may adopt a new process and tunnel only for the same
    /// configured server and the previously approved VPN entry addresses.
    func recoveryCandidate(observed: HappPin) -> HappPin? {
        guard serverID == observed.serverID, observed.peers.isSubset(of: peers),
              observed.processID > 0, observed.processBirth > 0 else { return nil }
        return HappPin(serverID: serverID, processID: observed.processID, processBirth: observed.processBirth,
                       peers: peers, tunnelInterface: observed.tunnelInterface)
    }
}
