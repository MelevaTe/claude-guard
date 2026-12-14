import Foundation

enum GuardTrialEnd: String, Codable {
    case manual, timer, watchdog, emergency

    var description: String {
        switch self {
        case .manual: return "Проба завершена вручную"
        case .timer: return "Таймер службы завершил пробу"
        case .watchdog: return "Независимый таймер завершил пробу"
        case .emergency: return "Проба завершена аварийной командой"
        }
    }
}

struct GuardTrialSummary: Codable, Equatable {
    let firstObservedAt: Date
    let offObservedAt: Date
    let deadline: Date
    let firstConfirmationAt: Date?
    var end: GuardTrialEnd? = nil

    var offObservedAfterDeadline: Bool { offObservedAt >= deadline }

    var observedSeconds: Int {
        let endTime = end == nil ? min(offObservedAt, deadline) : offObservedAt
        let interval = endTime.timeIntervalSince(firstObservedAt)
        let duration = end == nil ? min(interval, GuardConstants.trialDuration) : interval
        return Int(exactly: max(0, duration.rounded(.down))) ?? 0
    }

    var exitDescription: String {
        guard let firstConfirmationAt else { return "Подтверждённый выход не наблюдался" }
        return "Выход подтверждён — \(firstConfirmationAt.formatted(date: .omitted, time: .standard))"
    }

    var completionDescription: String {
        if let end { return end.description }
        return offObservedAfterDeadline
            ? "Выключение замечено после дедлайна"
            : "Выключение замечено до дедлайна"
    }

    var lines: [String] {
        let startLabel = end == nil ? "Начало наблюдения" : "Начало пробы"
        let endLabel = end == nil ? "Выключение замечено" : "Правила сняты"
        let durationLabel = end == nil ? "Время наблюдения" : "Длительность пробы"
        return [
            exitDescription,
            completionDescription,
            "\(startLabel) — \(firstObservedAt.formatted(date: .abbreviated, time: .standard))",
            "\(endLabel) — \(offObservedAt.formatted(date: .abbreviated, time: .standard))",
            "\(durationLabel) — \(observedSeconds) с"
        ]
    }

    var exportText: String { (["Последняя проба Claude Guard"] + lines).joined(separator: "\n") }
}

struct GuardTrialObservation {
    private struct Active {
        let deadline: Date
        let firstObservedAt: Date
        var firstConfirmationAt: Date?
    }

    private var active: Active?

    mutating func observe(_ status: FirewallStatus, at now: Date) -> GuardTrialSummary? {
        if status.enabled, let deadline = status.trialDeadline {
            if active?.deadline != deadline {
                active = Active(deadline: deadline, firstObservedAt: now)
            }
            if active?.firstConfirmationAt == nil, now < deadline, status.mode == .allowed,
               status.confirmationIssue(expectedCountry: status.selectedCountry ?? CountryCatalog.defaultCode,
                                        now: now) == nil {
                active?.firstConfirmationAt = now
            }
            return nil
        }

        guard let trial = active else { return nil }
        if status.enabled { active = nil }
        guard !status.enabled, status.mode == .off, status.trialDeadline == nil else { return nil }
        active = nil
        return GuardTrialSummary(firstObservedAt: trial.firstObservedAt, offObservedAt: now,
                                 deadline: trial.deadline, firstConfirmationAt: trial.firstConfirmationAt)
    }
}
