import XCTest
import Darwin
@testable import GuardCore

final class FirewallRulesTests: XCTestCase {
    func testPFOperationLockExcludesAnotherOpenAndReleasesOnFailure() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: directory) }
        let url = directory.appendingPathComponent("pf.lock")
        XCTAssertThrowsError(try PFOperationLock.withLock(at: url) {
            let other = open(url.path, O_RDWR | O_CLOEXEC)
            XCTAssertGreaterThanOrEqual(other, 0)
            guard other >= 0 else { throw POSIXError(.EIO) }
            defer { close(other) }
            let result = flock(other, LOCK_EX | LOCK_NB)
            let lockError = errno
            XCTAssertEqual(result, -1)
            XCTAssertEqual(lockError, EWOULDBLOCK)
            throw POSIXError(.EIO)
        })
        let reopened = open(url.path, O_RDWR | O_CLOEXEC)
        XCTAssertGreaterThanOrEqual(reopened, 0)
        guard reopened >= 0 else { throw POSIXError(.EIO) }
        defer { close(reopened) }
        XCTAssertEqual(flock(reopened, LOCK_EX | LOCK_NB), 0)
    }

    func testPFOperationLockRefusesSymbolicLink() throws {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        defer { try? FileManager.default.removeItem(at: directory) }
        let target = directory.appendingPathComponent("target")
        try Data().write(to: target)
        let url = directory.appendingPathComponent("pf.lock")
        try FileManager.default.createSymbolicLink(at: url, withDestinationURL: target)
        XCTAssertThrowsError(try PFOperationLock.withLock(at: url) {
            XCTFail("Must not lock through a symbolic link")
        })
    }
    let original = """
    # macOS default
    scrub-anchor "com.apple/*"
    nat-anchor "com.apple/*"
    rdr-anchor "com.apple/*"
    dummynet-anchor "com.apple/*"
    anchor "com.apple/*"
    load anchor "com.apple" from "/etc/pf.anchors/com.apple"

    """
    func pin(host: String = "203.0.113.9", port: UInt16 = 443, interface: String = "utun225") -> HappPin {
        HappPin(serverID: "approved-node", processID: 42, processBirth: 123,
                peers: [Peer(host: host, port: port)], tunnelInterface: interface)
    }
    func testAllowedModeHasNoPhysicalInterfaceOrFloatingStateException() throws {
        let rules = try FirewallRules.make(pin: pin(), allowTunnel: true)
        XCTAssertTrue(rules.contains("pass out quick on utun225 all no state"))
        XCTAssertTrue(rules.hasSuffix("block drop out quick all\n"))
        XCTAssertFalse(rules.contains("keep state"))
        XCTAssertFalse(rules.contains("on en0"))
        XCTAssertTrue(rules.contains("to 203.0.113.9 port 443 user 0 flags any no state"))
    }
    func testLockedModeAlsoClosesUserAccessToLocalHappProxies() throws {
        let rules = try FirewallRules.make(pin: pin(), allowTunnel: false)
        XCTAssertFalse(rules.contains("on utun225"))
        XCTAssertTrue(rules.contains("port { 10808, 10809 } user 0"))
        XCTAssertTrue(rules.contains("block drop out quick on lo0 inet proto tcp"))
        XCTAssertTrue(rules.hasSuffix("block drop out quick all\n"))
    }
    func testUntrustedStringsCannotBecomeFirewallSyntax() {
        for host in ["example.com", "1.1.1.1\npass out quick all", "0.0.0.0/0", "127.0.0.1"] {
            XCTAssertThrowsError(try FirewallRules.make(pin: pin(host: host), allowTunnel: true))
        }
        XCTAssertThrowsError(try FirewallRules.make(pin: pin(interface: "utun225\npass all"), allowTunnel: true))
        XCTAssertThrowsError(try FirewallRules.make(pin: pin(port: 80), allowTunnel: true))
    }
    func testIPv6EndpointIsValidatedAndHasExplicitFamily() throws {
        let rules = try FirewallRules.make(pin: pin(host: "2001:db8::9"), allowTunnel: true)
        XCTAssertTrue(rules.contains("inet6 proto tcp to 2001:db8::9 port 443"))
    }
    func testInstallIsIdempotentAndRemovalPreservesOriginal() throws {
        let path = "/etc/pf.anchors/com.melevate.ClaudeGuard"
        let installed = try FirewallRules.install(in: original, rulesPath: path)
        XCTAssertTrue(installed.hasPrefix("# BEGIN ClaudeGuard\nset state-policy if-bound"))
        XCTAssertEqual(try FirewallRules.install(in: installed, rulesPath: path), installed)
        XCTAssertEqual(try FirewallRules.removeManagedBlocks(installed), original)
        XCTAssertTrue(installed.range(of: "anchor \"com.melevate.ClaudeGuard\" quick")!.lowerBound < installed.range(of: "\nanchor \"com.apple/*\"")!.lowerBound)
    }
    func testCustomFirewallRulesAreNeverOverwritten() {
        XCTAssertThrowsError(try FirewallRules.install(in: "set skip on en0\n" + original,
            rulesPath: "/etc/pf.anchors/com.melevate.ClaudeGuard"))
        XCTAssertThrowsError(try FirewallRules.install(in: original + "pass out quick all\n",
            rulesPath: "/etc/pf.anchors/com.melevate.ClaudeGuard"))
        XCTAssertThrowsError(try FirewallRules.removeManagedBlocks("# BEGIN ClaudeGuard\n" + original))
    }

    func testRemovalDetachesOnlyGuardAndPreservesNeighboringFilters() {
        let neighbors = """
        scrub-anchor "com.apple/*"
        anchor "com.apple/*"
        anchor "com.melevate.ClaudeGuardOther"
        block drop out on en0 all
        """
        let active = "anchor \"\(FirewallRules.anchor)\" quick\n" + neighbors
        XCTAssertEqual(FirewallRules.removeLiveAttachment(active), neighbors)
        XCTAssertEqual(FirewallRules.removeLiveAttachment(neighbors), neighbors)
    }

    func testRemovalRestoresLiveFilterAfterApplyOrPersistenceFailure() {
        enum Failure: Error { case command }
        for failAt in ["apply", "persist", "none"] {
            var events: [String] = []
            func step(_ name: String) throws {
                events.append(name)
                if failAt == name { throw Failure.command }
            }
            let operation = {
                try FirewallRules.commitRemoval {
                    try step("apply")
                } persist: {
                    try step("persist")
                } restoreLive: {
                    try step("restore")
                }
            }
            switch failAt {
            case "apply":
                XCTAssertThrowsError(try operation())
                XCTAssertEqual(events, ["apply", "restore"])
            case "persist":
                XCTAssertThrowsError(try operation())
                XCTAssertEqual(events, ["apply", "persist", "restore"])
            default:
                XCTAssertNoThrow(try operation())
                XCTAssertEqual(events, ["apply", "persist"])
            }
        }
    }

    func testRemovalReportsWhenRollbackAlsoFails() {
        XCTAssertThrowsError(try FirewallRules.commitRemoval {
            throw FirewallFailure.command("apply failed")
        } persist: {
            XCTFail("Must not persist after a live apply failure")
        } restoreLive: {
            throw FirewallFailure.command("rollback failed")
        }) { error in
            XCTAssertTrue(error.localizedDescription.contains("apply failed"))
            XCTAssertTrue(error.localizedDescription.contains("rollback failed"))
        }
    }
    func testRecoveryBindsNewTunnelOnlyToApprovedServerAndPeers() throws {
        let approved = pin()
        let replacement = HappPin(serverID: approved.serverID, processID: 87, processBirth: 456,
                                  peers: [], tunnelInterface: "utun19")
        let updated = try XCTUnwrap(approved.recoveryCandidate(observed: replacement))
        XCTAssertEqual(updated.processID, 87)
        XCTAssertEqual(updated.tunnelInterface, "utun19")
        XCTAssertEqual(updated.peers, approved.peers)
        XCTAssertNoThrow(try FirewallRules.validate(updated))

        let otherServer = HappPin(serverID: "different", processID: 87, processBirth: 456,
                                  peers: approved.peers, tunnelInterface: "utun19")
        XCTAssertNil(approved.recoveryCandidate(observed: otherServer))
        XCTAssertNil(approved.recoveryCandidate(observed: pin(host: "203.0.113.10")))
    }
}
