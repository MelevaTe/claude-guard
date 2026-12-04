import Foundation
import OSLog

final class GuardJournal {
    private let directory: URL
    private let url: URL
    private let lockURL: URL
    private let logger = Logger(subsystem: GuardConstants.appID, category: "journal")

    init(directory: URL = RootDisk.directory) {
        self.directory = directory
        url = directory.appendingPathComponent("events.json")
        lockURL = directory.appendingPathComponent("events.lock")
    }

    func record(_ event: String, _ detail: String, trial: TrialEvent? = nil, date: Date = Date()) {
        do {
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
            try PFOperationLock.withLock(at: lockURL) {
                var events = try load()
                events.append(GuardEvent(date: date, event: event, detail: String(detail.prefix(1000)), trial: trial))
                try RootDisk.save(Self.retainRecent(events), to: url)
            }
        } catch {
            logger.error("Failed to save protection journal: \(error.localizedDescription, privacy: .private)")
        }
    }

    func read() -> [GuardEvent] {
        do { return try load() }
        catch {
            logger.error("Failed to read protection journal: \(error.localizedDescription, privacy: .private)")
            return []
        }
    }

    private func load() throws -> [GuardEvent] {
        do { return try RootDisk.load([GuardEvent].self, from: url) }
        catch let error as CocoaError where error.code == .fileReadNoSuchFile || error.code == .fileNoSuchFile {
            return []
        }
    }

    private static func retainRecent(_ events: [GuardEvent]) -> [GuardEvent] {
        let lastStarted = events.last { $0.trial?.stage == .started }?.trial?.id
        let lastEnded = events.last { $0.trial?.stage.ending != nil }?.trial?.id
        var kept = Set(events.indices.suffix(100))
        for id in Set([lastStarted, lastEnded].compactMap { $0 }) {
            let matching = events.indices.filter { events[$0].trial?.id == id }
            let start = matching.first { events[$0].trial?.stage == .started }
            let admit = matching.first { events[$0].trial?.stage == .admitted || events[$0].trial?.stage == .restored }
            let restore = matching.last { events[$0].trial?.stage == .restored }
            let end = matching.last { events[$0].trial?.stage.ending != nil }
            kept.formUnion([start, admit, restore, end].compactMap { $0 })
        }
        return kept.sorted().map { events[$0] }
    }

    func text() -> String {
        let formatter = ISO8601DateFormatter()
        return read().map { "\(formatter.string(from: $0.date)) \($0.event): \($0.detail)" }.joined(separator: "\n")
    }
}
