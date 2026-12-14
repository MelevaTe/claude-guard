import XCTest
@testable import GuardCore

final class PFRecoveryTests: XCTestCase {
    private let boot = """
    scrub-anchor "com.apple/*"
    nat-anchor "com.apple/*"
    rdr-anchor "com.apple/*"
    dummynet-anchor "com.apple/*"
    anchor "com.apple/*"
    load anchor "com.apple" from "/etc/pf.anchors/com.apple"

    """
    private let neighbor = "anchor \"com.apple/*\" all\n"
    private var attached: String { "anchor \"\(FirewallRules.anchor)\" quick all\n" + neighbor }

    private func temporaryDirectory() throws -> URL {
        let path = FileManager.default.temporaryDirectory.appendingPathComponent("GuardPFTests-\(UUID())")
        try FileManager.default.createDirectory(at: path, withIntermediateDirectories: false)
        addTeardownBlock { try? FileManager.default.removeItem(at: path) }
        return path
    }

    func testDisableRestoresBootAndLiveFilterAfterStateWriteFailure() throws {
        for policyRollbackFails in [false, true] {
            let directory = try temporaryDirectory()
            let root = directory.appendingPathComponent("pf.conf")
            let guarded = try FirewallRules.install(in: boot, rulesPath: "/etc/pf.anchors/" + FirewallRules.anchor)
            try Data(guarded.utf8).write(to: root)
            var steps: [String] = []
            var live = attached
            var state = PersistentFirewall(selectedCountry: "DE", enabled: true)
            let firewall = PFController(rootURL: root, directory: directory, run: { _, args, _ in
                if args == ["-s", "rules"] { return live }
                if args.first == "-n" { return "" }
                if args == ["-F", "states"] { steps.append("flush"); return "" }
                let candidate = URL(fileURLWithPath: try XCTUnwrap(args.last))
                steps.append(candidate.lastPathComponent)
                switch candidate.lastPathComponent {
                case "filter", "filter-before":
                    live = try String(contentsOf: candidate, encoding: .utf8)
                case "options-before" where policyRollbackFails:
                    throw FirewallFailure.command("test policy restoration error")
                case "options", "options-before":
                    break
                default:
                    XCTFail("Unexpected PF command \(args.first ?? "")")
                }
                return ""
            }, saveState: { saved in
                steps.append("state")
                XCTAssertFalse(saved.enabled)
                XCTAssertEqual(try Data(contentsOf: root), Data(self.boot.utf8))
                throw FirewallFailure.command("test state write error")
            })

            XCTAssertThrowsError(try firewall.disable(state: &state)) { error in
                XCTAssertTrue(error.localizedDescription.contains("test state write error"))
                XCTAssertEqual(error.localizedDescription.contains("test policy restoration error"), policyRollbackFails)
            }
            XCTAssertEqual(steps, ["filter", "options", "state", "options-before", "filter-before", "flush"])
            XCTAssertEqual(try Data(contentsOf: root), Data(guarded.utf8))
            XCTAssertEqual(live, attached)
            XCTAssertTrue(state.enabled)
            XCTAssertEqual(state.selectedCountry, "DE")
            XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: directory.path), ["pf.conf"])
        }
    }

    func testFailedRollbackPreflightLeavesLiveAndBootUntouched() throws {
        let directory = try temporaryDirectory()
        let root = directory.appendingPathComponent("pf.conf")
        let guarded = try FirewallRules.install(in: boot, rulesPath: "/etc/pf.anchors/" + FirewallRules.anchor)
        try Data(guarded.utf8).write(to: root)
        var state = PersistentFirewall(enabled: true)
        var checkedRollback = false
        let firewall = PFController(rootURL: root, directory: directory, run: { _, args, _ in
            if args == ["-s", "rules"] { return self.attached }
            XCTAssertEqual(args.first, "-n", "No live command may run before all preflights succeed")
            if args.last?.hasSuffix("/filter-before") == true {
                checkedRollback = true
                throw FirewallFailure.command("test rollback preflight error")
            }
            return ""
        }, saveState: { _ in XCTFail("No save may run after a preflight failure") })

        XCTAssertThrowsError(try firewall.disable(state: &state))
        XCTAssertTrue(checkedRollback)
        XCTAssertTrue(state.enabled)
        XCTAssertEqual(try Data(contentsOf: root), Data(guarded.utf8))
    }

    func testRootDiskWriteFailureCleansUpTemporaryFile() throws {
        let directory = try temporaryDirectory()
        let occupied = directory.appendingPathComponent("occupied")
        try FileManager.default.createDirectory(at: occupied, withIntermediateDirectories: false)
        let previous = occupied.appendingPathComponent("previous")
        try Data("previous".utf8).write(to: previous)

        XCTAssertThrowsError(try RootDisk.write(Data("new".utf8), to: occupied))
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: directory.path), ["occupied"])
        XCTAssertEqual(try Data(contentsOf: previous), Data("previous".utf8))
    }

    func testWatchdogReadsReplacementTrialOnlyAfterAcquiringLock() throws {
        let old = UUID()
        let new = UUID()
        let now = Date(timeIntervalSinceReferenceDate: 1_000)
        var state = PersistentFirewall(enabled: true, trialID: old, trialDeadline: now)
        let recovered = try TrialRecovery.expire(old, withLock: { operation in
            // The replacement won the operation lock while the old watchdog waited.
            state = PersistentFirewall(enabled: true, trialID: new, trialDeadline: now)
            return try operation()
        }, loadState: { state }, now: { now }, disable: { _ in
            XCTFail("The old watchdog must leave the replacement trial alone")
        })
        XCTAssertFalse(recovered)
        XCTAssertEqual(state.trialID, new)
        XCTAssertTrue(state.enabled)
    }

    func testWatchdogDoesNotRollbackAgainAfterAnotherProcessWon() throws {
        let trial = UUID()
        let now = Date(timeIntervalSinceReferenceDate: 1_000)
        var disk = PersistentFirewall(enabled: true, trialID: trial, trialDeadline: now)
        var removals = 0

        func attempt() throws -> Bool {
            try TrialRecovery.expire(trial, withLock: { try $0() }, loadState: { disk }, now: { now }) { state in
                removals += 1
                state = PersistentFirewall(disableID: UUID())
                disk = state
            }
        }
        XCTAssertTrue(try attempt())
        XCTAssertFalse(try attempt())
        XCTAssertEqual(removals, 1)
    }

    func testWatchdogCommitsSummaryWithDisabledState() throws {
        let directory = try temporaryDirectory()
        let root = directory.appendingPathComponent("pf.conf")
        try Data(boot.utf8).write(to: root)
        let now = Date(timeIntervalSinceReferenceDate: 1_000)
        let trial = UUID()
        var disk = PersistentFirewall(enabled: true, trialID: trial, trialDeadline: now,
                                      trialStartedAt: now.addingTimeInterval(-45),
                                      trialFirstConfirmationAt: now.addingTimeInterval(-40))
        let firewall = PFController(rootURL: root, directory: directory, run: { _, args, _ in
            XCTAssertEqual(args, ["-s", "rules"])
            return self.neighbor
        }, saveState: { disk = $0 })
        let expired = try TrialRecovery.expire(trial, withLock: { try $0() }, loadState: { disk }, now: { now }) {
            try firewall.disable(state: &$0, endingTrial: .watchdog, now: { now })
        }
        XCTAssertTrue(expired)
        XCTAssertFalse(disk.enabled)
        XCTAssertNil(disk.trialID)
        XCTAssertEqual(disk.lastTrialSummary?.end, .watchdog)
        XCTAssertEqual(disk.lastTrialSummary?.firstConfirmationAt, now.addingTimeInterval(-40))
        XCTAssertEqual(disk.lastTrialSummary?.offObservedAt, now)
    }
}
