import XCTest
@testable import GuardCore

private final class RecordedPF: FirewallOperating {
    enum Change: Equatable {
        case installLocked(HappPin)
        case access(HappPin, allowed: Bool)
        case disable
    }

    var changes: [Change] = []
    private var active = false
    private let persist: (PersistentFirewall) -> Void

    init(persist: @escaping (PersistentFirewall) -> Void) { self.persist = persist }

    func installLocked(pin: HappPin, state: inout PersistentFirewall) throws {
        changes.append(.installLocked(pin))
        active = true
    }

    func setAccess(pin: HappPin, allowed: Bool) throws { changes.append(.access(pin, allowed: allowed)) }
    func verified() throws -> Bool { active }
    func diagnostics() -> String { "" }

    func disable(state: inout PersistentFirewall, endingTrial: GuardTrialEnd, now: () -> Date) throws {
        changes.append(.disable)
        active = false
        let disabled = state.disabled(endingTrial: endingTrial, at: now())
        persist(disabled)
        state = disabled
    }
}

private final class EngineScenario: FirewallEnvironment {
    private(set) lazy var pf = RecordedPF { [unowned self] in self.disk = $0 }
    var firewall: any FirewallOperating { pf }
    var now = Date(timeIntervalSinceReferenceDate: 1_000)
    var installationExists: Bool { true }
    var bootRulesAreUnmanaged: Bool { true }
    var disk: PersistentFirewall
    var observed: HappPin
    var verify: (Int, String) async throws -> Void = { _, _ in }
    var networkChecks: [NetworkCheck] = []
    var routes: String?
    var beforePFOperation: (() -> Void)?
    private(set) var countryRequests = [String]()
    private(set) var launchedTrial: UUID?
    private(set) var ensuredConnection = false
    private(set) var reconnects = 0

    init(pin: HappPin, enabled: Bool) {
        disk = PersistentFirewall(selectedCountry: "DE", enabled: enabled, pin: enabled ? pin : nil)
        observed = pin
    }

    func loadState() throws -> PersistentFirewall { disk }
    func saveState(_ state: PersistentFirewall) throws { disk = state }
    func withPFOperation<T>(_ operation: () throws -> T) throws -> T {
        beforePFOperation?()
        return try operation()
    }

    func selectedServer() throws -> String { observed.serverID }
    func selectedServerName(serverID: String) -> String? { serverID }
    func capture(permitNoConnections: Bool, includeConnecting: Bool) throws -> HappPin { observed }
    func approvalPin() throws -> HappPin { observed }
    func verifyCountry(_ expected: String) async throws {
        countryRequests.append(expected)
        try await verify(countryRequests.count, expected)
    }
    func command(_ executable: String, _ arguments: [String]) throws -> String {
        if executable == "/usr/sbin/netstat", arguments == ["-rn"], let routes { return routes }
        XCTFail("Unexpected system command in scenario: \(executable)")
        throw FirewallFailure.command("Unexpected system command")
    }
    func connectHapp() -> Bool {
        guard routes != nil else { XCTFail("Unexpected HAPP reconnect"); return false }
        reconnects += 1
        return true
    }
    func ensureHappConnected() { ensuredConnection = true }
    func launchRecovery(_ trial: UUID, seconds: TimeInterval) throws { launchedTrial = trial }
    func checkNetwork(tunnel: String, expected: String) async -> [NetworkCheck] { networkChecks }
    func systemExit(expected: String) async -> NetworkCheck { .systemExit(country: expected, expected: expected) }
}

private actor SuspendedCountryReply {
    private let started: XCTestExpectation
    private var reply: CheckedContinuation<Void, Never>?
    private var released = false

    init(started: XCTestExpectation) { self.started = started }

    func wait() async {
        await withCheckedContinuation { continuation in
            started.fulfill()
            if released {
                continuation.resume()
            } else {
                reply = continuation
            }
        }
    }

    func release() {
        released = true
        reply?.resume()
        reply = nil
    }
}

final class FirewallEngineTests: XCTestCase {
    func testScopedPhysicalDefaultAllowsReconnectWhileTunnelOwnsPreferredRoute() async throws {
        let original = pin()
        let scenario = EngineScenario(pin: original, enabled: true)
        let engine = await makeEngine(scenario)
        let tunnel = "default 10.0.0.1 UGScg utun3"
        let scoped = "default 192.0.2.1 UGScIg en0"
        scenario.routes = tunnel + "\n" + "default 192.0.2.1 UGR en1"
        scenario.verify = { request, _ in
            if request <= 2 { throw CountryCheckFailure.proxyUnavailable("Proxy unavailable") }
        }
        scenario.now.addTimeInterval(4)

        await engine.tick()
        let withoutPhysical = try await status(engine)
        XCTAssertEqual(withoutPhysical.recoveryIssue, .networkUnavailable)
        XCTAssertEqual(scenario.reconnects, 0)

        scenario.routes = tunnel + "\n" + scoped
        scenario.now.addTimeInterval(2)
        await engine.tick()
        let reconnecting = try await status(engine)
        XCTAssertEqual(reconnecting.mode, .locked)
        XCTAssertEqual(reconnecting.activity, .reconnectingHapp)
        XCTAssertEqual(scenario.reconnects, 1)
        XCTAssertEqual(scenario.pf.changes, [.installLocked(original)])

        scenario.now.addTimeInterval(4)
        await engine.tick()
        let recovered = try await status(engine)
        XCTAssertEqual(recovered.mode, .allowed)
        XCTAssertEqual(scenario.pf.changes.last, .access(original, allowed: true))
    }

    func testCompletedTrialSurvivesServiceRestart() async throws {
        let scenario = EngineScenario(pin: pin(), enabled: false)
        let engine = await makeEngine(scenario)
        let initialTime = scenario.now
        _ = await engine.enable(trial: true, trialSeconds: 45)
        XCTAssertEqual(scenario.disk.trialFirstConfirmationAt, initialTime)
        scenario.now.addTimeInterval(9)
        let finished = try decode(await engine.disable())
        let summary = try XCTUnwrap(finished.lastTrialSummary)
        XCTAssertEqual(summary.end, .manual)
        XCTAssertEqual(summary.observedSeconds, 9)

        let restarted = await makeEngine(scenario)
        let restartedStatus = try await status(restarted)
        XCTAssertEqual(restartedStatus.lastTrialSummary, summary)
        _ = await restarted.disable()
        XCTAssertEqual(scenario.disk.lastTrialSummary, summary)
    }

    func testServiceRechecksTrialAfterItWaitsForPFOperation() async throws {
        let original = pin()
        let scenario = EngineScenario(pin: original, enabled: true)
        let old = UUID()
        let new = UUID()
        scenario.disk.trialID = old
        scenario.disk.trialDeadline = scenario.now.addingTimeInterval(1)
        let engine = await makeEngine(scenario)
        scenario.now.addTimeInterval(1)
        scenario.beforePFOperation = { [unowned scenario] in
            scenario.disk.trialID = new
            scenario.disk.trialDeadline = scenario.now.addingTimeInterval(45)
        }

        let reply = try decode(await engine.expireTrial(old))
        XCTAssertEqual(reply.mode, .locked)
        XCTAssertTrue(scenario.disk.enabled)
        XCTAssertEqual(scenario.disk.trialID, new)
        XCTAssertEqual(scenario.pf.changes, [.installLocked(original)])
    }

    private func pin(server: String = "approved", process: Int32 = 1, address: String = "192.0.2.1") -> HappPin {
        HappPin(serverID: server, processID: process, processBirth: UInt64(process),
                peers: [Peer(host: address, port: 443)], tunnelInterface: "utun3")
    }

    private func makeEngine(_ scenario: EngineScenario) async -> FirewallEngine {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("GuardEngineTests-\(UUID())")
        addTeardownBlock { try? FileManager.default.removeItem(at: directory) }
        let engine = FirewallEngine(environment: scenario, journal: GuardJournal(directory: directory))
        await engine.bootstrap()
        return engine
    }

    private func status(_ engine: FirewallEngine) async throws -> FirewallStatus {
        try decode(await engine.status())
    }

    private func decode(_ data: Data) throws -> FirewallStatus {
        try JSONDecoder().decode(FirewallStatus.self, from: data)
    }

    func testLateSuccessFromOldSessionCannotUnlockNewRoute() async throws {
        let original = pin()
        let replacement = pin(process: 2)
        let scenario = EngineScenario(pin: original, enabled: true)
        let engine = await makeEngine(scenario)
        let started = expectation(description: "Old session reached the country check")
        let reply = SuspendedCountryReply(started: started)
        scenario.verify = { request, _ in if request == 1 { await reply.wait() } }

        let oldTick = Task { await engine.tick() }
        await fulfillment(of: [started], timeout: 2)
        scenario.observed = replacement
        await engine.networkChanged("NWPath: satisfied")
        await reply.release()
        await oldTick.value

        let waiting = try await status(engine)
        XCTAssertEqual(waiting.mode, .locked)
        XCTAssertEqual(scenario.pf.changes, [.installLocked(original)])
        scenario.now.addTimeInterval(3)
        await engine.tick()
        let restored = try await status(engine)
        XCTAssertEqual(restored.mode, .allowed)
        XCTAssertEqual(restored.country, "DE")
        XCTAssertEqual(scenario.disk.pin, replacement)
        XCTAssertEqual(scenario.pf.changes.last, .access(replacement, allowed: true))
        XCTAssertEqual(scenario.countryRequests, ["DE", "DE"])
    }

    func testDisableWhileWaitingForCountryCannotBeUndoneByTheReply() async throws {
        let original = pin()
        let scenario = EngineScenario(pin: original, enabled: false)
        let engine = await makeEngine(scenario)
        let started = expectation(description: "Enable reached the locked country check")
        let reply = SuspendedCountryReply(started: started)
        scenario.verify = { request, _ in if request == 2 { await reply.wait() } }

        let enabling = Task { await engine.enable() }
        await fulfillment(of: [started], timeout: 2)
        let disabling = await engine.disable()
        await reply.release()
        let enabledReply = await enabling.value

        XCTAssertEqual(try decode(disabling).mode, .off)
        XCTAssertEqual(try decode(enabledReply).mode, .off)
        XCTAssertEqual(scenario.pf.changes, [.installLocked(original), .disable])
        XCTAssertFalse(scenario.disk.enabled)
    }

    func testUnexpectedCountryRevokesAnAlreadyAllowedRoute() async throws {
        let original = pin()
        let scenario = EngineScenario(pin: original, enabled: true)
        let engine = await makeEngine(scenario)
        await engine.tick()
        let initial = try await status(engine)
        XCTAssertEqual(initial.mode, .allowed)

        scenario.verify = { _, expected in throw CountryCheckFailure.unexpectedCountry("NL вместо \(expected)") }
        scenario.now.addTimeInterval(HealthTiming.countryInterval)
        await engine.tick()

        let blocked = try await status(engine)
        XCTAssertEqual(blocked.mode, .locked)
        XCTAssertEqual(blocked.needsCountryReview, true)
        XCTAssertNil(blocked.checkedAt)
        XCTAssertEqual(scenario.pf.changes, [.installLocked(original), .access(original, allowed: true),
                                             .access(original, allowed: false)])
    }

    func testNewEntryRequiresFreshApprovalAndRejectsChangedSnapshot() async throws {
        let original = pin()
        let scenario = EngineScenario(pin: original, enabled: true)
        let engine = await makeEngine(scenario)
        let shown = pin(process: 2, address: "192.0.2.2")
        scenario.observed = shown
        await engine.tick()
        let first = try await status(engine)
        XCTAssertTrue(first.needsServerApproval == true)
        let oldApproval = try XCTUnwrap(first.serverApproval)
        XCTAssertFalse(oldApproval.serverChanged)

        let changed = pin(process: 3, address: "192.0.2.3")
        scenario.observed = changed
        let rejected = try decode(await engine.enable(approvalID: oldApproval.id))
        XCTAssertEqual(rejected.mode, .locked)
        XCTAssertEqual(scenario.pf.changes, [.installLocked(original)])
        XCTAssertEqual(scenario.disk.pin, original)
        XCTAssertTrue(scenario.countryRequests.isEmpty)

        let newApproval = try XCTUnwrap(rejected.serverApproval)
        XCTAssertNotEqual(newApproval.id, oldApproval.id)
        let granted = try decode(await engine.enable(approvalID: newApproval.id))
        XCTAssertEqual(granted.mode, .allowed)
        XCTAssertEqual(scenario.disk.pin, changed)
        XCTAssertEqual(scenario.countryRequests, ["DE"])
        XCTAssertEqual(scenario.pf.changes, [.installLocked(original), .installLocked(changed),
                                             .access(changed, allowed: true)])
    }

    func testTrialCanExpireWhileCountryCheckIsSuspended() async throws {
        let original = pin()
        let scenario = EngineScenario(pin: original, enabled: false)
        let engine = await makeEngine(scenario)
        let started = expectation(description: "Trial reached the locked country check")
        let reply = SuspendedCountryReply(started: started)
        scenario.verify = { request, _ in if request == 2 { await reply.wait() } }

        let trial = Task { await engine.enable(trial: true, trialSeconds: 45) }
        await fulfillment(of: [started], timeout: 2)
        let launchedTrial = scenario.launchedTrial
        let persistedTrial = scenario.disk.trialID
        let deadline = scenario.disk.trialDeadline
        if let deadline { scenario.now = deadline }
        await engine.tick()
        await reply.release()
        let trialReply = await trial.value

        XCTAssertNotNil(deadline)
        XCTAssertNotNil(launchedTrial)
        XCTAssertEqual(launchedTrial, persistedTrial)
        XCTAssertEqual(try decode(trialReply).mode, .off)
        XCTAssertEqual(try decode(trialReply).lastTrialSummary?.end, .timer)
        XCTAssertNil(scenario.disk.lastTrialSummary?.firstConfirmationAt)
        XCTAssertEqual(scenario.pf.changes, [.installLocked(original), .disable])
        XCTAssertNil(scenario.disk.trialID)
        XCTAssertTrue(scenario.ensuredConnection)
    }

    func testCountryReplyAtTrialDeadlineCannotOpenPFBeforeExpiryTick() async throws {
        let original = pin()
        let scenario = EngineScenario(pin: original, enabled: false)
        let engine = await makeEngine(scenario)
        scenario.verify = { request, _ in
            if request == 2 { scenario.now = try XCTUnwrap(scenario.disk.trialDeadline) }
        }

        let response = try decode(await engine.enable(trial: true, trialSeconds: 45))
        scenario.verify = { _, _ in }
        XCTAssertEqual(response.mode, .locked)
        XCTAssertEqual(scenario.pf.changes, [.installLocked(original)])
        await engine.tick()
        let expired = try await status(engine)
        XCTAssertEqual(expired.mode, .off)
        XCTAssertEqual(scenario.pf.changes, [.installLocked(original), .disable])
    }

    func testConfirmedViolationHoldsLockUntilExplicitEnableAfterDisable() async throws {
        let original = pin()
        let scenario = EngineScenario(pin: original, enabled: true)
        let engine = await makeEngine(scenario)
        await engine.tick()
        let healthy = try await status(engine)
        XCTAssertEqual(healthy.mode, .allowed)
        scenario.networkChecks = [NetworkCheck(title: "Прямой IPv4", result: "TCP соединение прошло", outcome: .violation)]
        _ = await engine.checkNetwork()
        await engine.networkChanged("NWPath: satisfied")
        scenario.now.addTimeInterval(HealthTiming.staleAfter)
        await engine.tick()
        let repeatedEnable = try decode(await engine.enable())

        XCTAssertEqual(repeatedEnable.mode, .locked)
        XCTAssertEqual(repeatedEnable.recoveryIssue, .networkPolicyViolation)
        XCTAssertEqual(scenario.countryRequests, ["DE"])
        XCTAssertEqual(scenario.pf.changes.last, .access(original, allowed: false))

        _ = await engine.disable()
        let explicitlyEnabled = try decode(await engine.enable())
        XCTAssertEqual(explicitlyEnabled.mode, .allowed)
        XCTAssertEqual(scenario.countryRequests, ["DE", "DE", "DE"])
        XCTAssertEqual(scenario.pf.changes.suffix(3), [.disable, .installLocked(original), .access(original, allowed: true)])
    }
}
