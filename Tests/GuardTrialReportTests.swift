import XCTest
@testable import GuardCore

final class GuardTrialReportTests: XCTestCase {
    func testOlderJournalAndStatusStillDecode() throws {
        let journal = Data(#"[{"date":120,"event":"trial_ended","detail":"legacy"}]"#.utf8)
        let events = try JSONDecoder().decode([GuardEvent].self, from: journal)
        XCTAssertEqual(events.first?.notice?.message, "Пробный режим завершён, защита выключена")
        XCTAssertNil(GuardTrialSummary.latest(in: events))

        let payload = Data(#"{"mode":"off","enabled":false,"reason":"legacy","rulesVerified":false}"#.utf8)
        let status = try JSONDecoder().decode(FirewallStatus.self, from: payload)
        XCTAssertEqual(status.mode, .off)
        XCTAssertNil(status.lastTrial)
    }

    func testTwoJournalWritersKeepCompletedTrialAndLatestEvents() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        addTeardownBlock { try FileManager.default.removeItem(at: directory) }
        let service = GuardJournal(directory: directory)
        let watchdog = GuardJournal(directory: directory)
        let trial = UUID()
        let start = Date(timeIntervalSinceReferenceDate: 100)
        service.record("trial_started", "start", trial: TrialEvent(id: trial, stage: .started), date: start)
        DispatchQueue.concurrentPerform(iterations: 20) { index in
            let writer = index.isMultiple(of: 2) ? service : watchdog
            writer.record("network_event", String(index))
        }
        XCTAssertEqual(service.read().filter { $0.event == "network_event" }.count, 20)
        service.record("allowed", "first", trial: TrialEvent(id: trial, stage: .admitted),
                       date: start.addingTimeInterval(4))
        service.record("restored", "fresh", trial: TrialEvent(id: trial, stage: .restored),
                       date: start.addingTimeInterval(22))
        watchdog.record("trial_ended", "ended", trial: TrialEvent(id: trial, stage: .watchdog),
                        date: start.addingTimeInterval(49))
        let next = UUID()
        for _ in 0..<105 { service.record("network_event", "after the trial") }
        service.record("trial_started", "next", trial: TrialEvent(id: next, stage: .started))

        let summary = try XCTUnwrap(GuardTrialSummary.latest(in: service.read()))
        XCTAssertEqual(summary.startedAt, start)
        XCTAssertEqual(summary.duration, 49)
        XCTAssertEqual(summary.ending, .watchdog)
        XCTAssertEqual(summary.admittedAt, start.addingTimeInterval(4))
        XCTAssertEqual(summary.restoredAt, start.addingTimeInterval(22))
    }

    func testPublicReportUsesOnlyAllowlistedValues() {
        let start = Date(timeIntervalSinceReferenceDate: 100)
        let trial = GuardTrialSummary(startedAt: start, endedAt: start.addingTimeInterval(45),
                                      admittedAt: nil, restoredAt: nil, ending: .timer)
        let sensitive = "192.0.2.18 2001:db8::1 utun225 private-server testing-token"
        let status = FirewallStatus(mode: .off, enabled: false, reason: sensitive,
                                    country: "DE", rulesVerified: false,
                                    recentEvents: [GuardNotice(date: start, message: sensitive)],
                                    helperRevision: 21, lastTrial: trial)
        let report = GuardPublicReport.make(appVersion: "0.4.15", status: status)
        XCTAssertEqual(report, """
        Claude Guard 0.4.15
        Защита: Выключена
        Ревизия службы: 21

        Последняя проба
        Таймер службы снял правила
        Длительность: 45 с
        Подтверждённый выход за время пробы не зафиксирован
        """)
    }
}
