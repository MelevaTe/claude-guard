import XCTest
@testable import GuardCore

final class GuardStatusTests: XCTestCase {
    func testOlderHelperStatusDecodesWithoutApprovalCandidate() throws {
        let data = Data(#"{"mode":"locked","enabled":true,"reason":"Changed","rulesVerified":true,"needsServerApproval":true,"helperRevision":16}"#.utf8)
        let status = try JSONDecoder().decode(FirewallStatus.self, from: data)
        XCTAssertEqual(status.needsServerApproval, true)
        XCTAssertNil(status.serverApproval)
    }

    @MainActor
    func testLostMutationReplyUsesFreshStatusWithoutSendingAgain() async throws {
        let now = Date()
        for mode: FirewallMode in [.off, .locked, .allowed] {
            var events = [String]()
            let current = FirewallStatus(mode: mode, enabled: mode != .off, reason: "",
                                         country: mode == .allowed ? "DE" : nil,
                                         checkedAt: mode == .allowed ? now : nil,
                                         rulesVerified: mode != .off)
            let resolved = try await ProtectionCommand.resolve(send: {
                events.append("send")
                throw URLError(.timedOut)
            }, refreshing: {
                events.append("refreshing")
            }, readStatus: {
                events.append("status")
                return current
            })
            XCTAssertEqual(events, ["send", "refreshing", "status"])
            XCTAssertEqual(resolved.mode, mode)
            XCTAssertEqual(resolved.enabled, mode != .off)
            if mode == .allowed {
                XCTAssertNotNil(resolved.confirmationIssue(expectedCountry: "DE",
                    now: now.addingTimeInterval(HealthTiming.staleAfter)))
            }
        }
    }

    @MainActor
    func testUnavailableStatusLeavesOutcomeUnconfirmed() async {
        var refreshing = false
        do {
            _ = try await ProtectionCommand.resolve(send: {
                throw URLError(.timedOut)
            }, refreshing: {
                refreshing = true
            }, readStatus: {
                throw URLError(.cannotConnectToHost)
            })
            XCTFail("An unavailable service cannot confirm the outcome")
        } catch {
            XCTAssertTrue(refreshing)
            XCTAssertEqual((error as? URLError)?.code, .cannotConnectToHost)
        }
    }

    @MainActor
    func testRejectedBeforeSendDoesNotReconcile() async {
        do {
            _ = try await ProtectionCommand.resolve(send: {
                throw FirewallCommandNotSent(message: "No proxy")
            }, refreshing: {
                XCTFail("The command was not dispatched")
            }, readStatus: {
                XCTFail("Unexpected status request")
                throw URLError(.badServerResponse)
            })
            XCTFail("The command was not dispatched")
        } catch {
            XCTAssertEqual((error as? FirewallCommandNotSent)?.message, "No proxy")
        }
    }

    func testSystemExitDistinguishesMismatchFromMissingEvidence() {
        XCTAssertEqual(NetworkCheck.systemExit(country: "DE", expected: "DE").outcome, .confirmed)
        XCTAssertEqual(NetworkCheck.systemExit(country: "NL", expected: "DE").outcome, .violation)
        XCTAssertEqual(NetworkCheck.systemExit(country: nil, expected: "DE").outcome, .inconclusive)
    }

    func testOnlyConfirmedViolationsTriggerTheNetworkPolicy() {
        let incomplete = [NetworkCheckOutcome.timedOut, .unavailable, .notApplicable, .inconclusive, .confirmed]
            .map { NetworkCheck(title: "Probe", result: "", outcome: $0) }
        XCTAssertNil(NetworkCheck.violation(in: incomplete))
        let direct = NetworkCheck(title: "IPv4", result: "TCP connected", outcome: .violation)
        XCTAssertEqual(NetworkCheck.violation(in: incomplete + [direct])?.title, direct.title)
    }

    func testNetworkCheckRemainsDecodableWithoutAnOutcome() throws {
        let legacy = Data(#"{"title":"IPv4","result":"Unavailable","passed":false}"#.utf8)
        XCTAssertNil(try JSONDecoder().decode(NetworkCheck.self, from: legacy).outcome)
    }
    func testProtectionRequiresActiveIntentVerifiedRulesAndFreshCountry() {
        let now = Date(timeIntervalSinceReferenceDate: 100)
        var status = FirewallStatus(mode: .allowed, enabled: true, reason: "", country: "DE",
                                    checkedAt: now.addingTimeInterval(-59), rulesVerified: true)
        XCTAssertNil(status.confirmationIssue(expectedCountry: "DE", now: now))
        XCTAssertNotNil(status.confirmationIssue(expectedCountry: "NL", now: now))
        XCTAssertNotNil(status.confirmationIssue(expectedCountry: "DE", now: now.addingTimeInterval(1)))
        XCTAssertNotNil(status.confirmationIssue(expectedCountry: "DE", now: now.addingTimeInterval(-60)))
        status.mode = .locked
        XCTAssertNil(status.confirmationIssue(expectedCountry: "DE", now: now.addingTimeInterval(1)))
        status.rulesVerified = false
        XCTAssertNotNil(status.confirmationIssue(expectedCountry: "DE", now: now))
        status.rulesVerified = true
        status.enabled = false
        XCTAssertNotNil(status.confirmationIssue(expectedCountry: "DE", now: now))
    }

    func testWiFiRecoveryCombinesEventsAndKeepsItsDuration() throws {
        func event(_ second: Double, _ name: String, _ detail: String = "") -> GuardEvent {
            GuardEvent(date: Date(timeIntervalSinceReferenceDate: second), event: name, detail: detail)
        }
        let groups = GuardIncident.group([
            event(1, "network_event"), event(2, "wifi_changed"), event(2.1, "locked"),
            event(5, "happ_reconnect"), event(10, "restored", "Два подтверждения DE; 2 адреса VPN"),
            event(15, "server_changed"), event(16, "locked")
        ])
        XCTAssertEqual(groups.count, 2)
        XCTAssertNil(groups[0].duration, "An open incident is not a successful recovery")
        XCTAssertEqual(groups[0].title, "Сервер HAPP требует подтверждения")
        XCTAssertEqual(groups[1].title, "Wi-Fi изменился")
        XCTAssertEqual(groups[1].duration, 9)
        XCTAssertTrue(try XCTUnwrap(groups[1].summary).contains("Германия"))
        XCTAssertEqual(groups[1].events.count, 5)
    }

    func testAttentionAlertsSkipBriefRecoveryAndNotifyOnlyOnce() {
        var alerts = ProtectionAlerts()
        let start = Date(timeIntervalSinceReferenceDate: 100)
        XCTAssertNil(alerts.observe("Ждём HAPP", now: start))
        XCTAssertNil(alerts.observe("Ждём HAPP", now: start.addingTimeInterval(29)))
        XCTAssertNil(alerts.observe(nil, now: start.addingTimeInterval(29)))
        XCTAssertNil(alerts.observe("Ждём HAPP", now: start.addingTimeInterval(30)))
        XCTAssertEqual(alerts.observe("HAPP не отвечает", now: start.addingTimeInterval(60)), "HAPP не отвечает")
        XCTAssertNil(alerts.observe("Ждём сеть", now: start.addingTimeInterval(70)))
        XCTAssertNil(alerts.observe(nil, now: start.addingTimeInterval(80)))
        XCTAssertEqual(alerts.observe("Подтвердите сервер", immediate: true, now: start.addingTimeInterval(81)),
                       "Подтвердите сервер")
        XCTAssertNil(alerts.observe("Подтвердите сервер", immediate: true, now: start.addingTimeInterval(82)))
    }
}
