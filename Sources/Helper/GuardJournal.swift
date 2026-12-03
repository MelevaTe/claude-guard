import Foundation

final class GuardJournal {
    private let url: URL
    private var events: [GuardEvent]
    init(directory: URL = RootDisk.directory) {
        url = directory.appendingPathComponent("events.json")
        events = (try? RootDisk.load([GuardEvent].self, from: url)) ?? []
    }
    func record(_ event: String, _ detail: String) {
        events.append(GuardEvent(date: Date(), event: event, detail: String(detail.prefix(1000))))
        events = Array(events.suffix(100))
        try? RootDisk.save(events, to: url)
    }
    func recent() -> [GuardNotice] {
        Array(events.reversed().lazy.compactMap(\.notice).prefix(6))
    }

    func recentIncidents() -> [GuardIncident] {
        GuardIncident.group(events)
    }

    func text() -> String {
        let formatter = ISO8601DateFormatter()
        return events.map { "\(formatter.string(from: $0.date)) \($0.event): \($0.detail)" }.joined(separator: "\n")
    }
}
