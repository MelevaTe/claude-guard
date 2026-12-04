import XCTest
@testable import GuardCore

final class CompatibilityTests: XCTestCase {
    func testHappReadsServerFromBinaryPreferences() throws {
        let home = try temporaryDirectory()
        try writeHappPreferences([
            "Preferences.lastServerGuid": "fixture-server",
            "Preferences.lastServerName": "  Test\tserver  DE  "
        ], home: home)

        XCTAssertEqual(try HappMonitor.selectedServer(home: home), "fixture-server")
        XCTAssertEqual(HappMonitor.selectedServerName(home: home, serverID: "fixture-server"), "Test server DE")
        XCTAssertNil(HappMonitor.selectedServerName(home: home, serverID: "previous-server"))
    }

    func testHappRejectsMissingServerAndHidesURLInName() throws {
        let home = try temporaryDirectory()
        try writeHappPreferences(["Preferences.lastServerName": "Test server"], home: home)
        XCTAssertThrowsError(try HappMonitor.selectedServer(home: home))

        try writeHappPreferences([
            "Preferences.lastServerGuid": "fixture-server",
            "Preferences.lastServerName": "https://example.invalid/demo"
        ], home: home)
        XCTAssertEqual(try HappMonitor.selectedServer(home: home), "fixture-server")
        XCTAssertNil(HappMonitor.selectedServerName(home: home, serverID: "fixture-server"))
    }

    func testPFVerifiesActiveAnchorFromMacOSCommandOutput() throws {
        let output = PFOutput()
        XCTAssertTrue(try prepareFirewall(output).verified())
    }

    func testPFRejectsDisabledFilterAndPhysicalInterfaceSkip() throws {
        let output = PFOutput()
        let firewall = try prepareFirewall(output)
        let enabledInfo = output.info
        output.info = "Status: Disabled                              Debug: Urgent\n"
        XCTAssertThrowsError(try firewall.verified())

        output.info = enabledInfo
        output.interfaces += "en0 (skip)\n"
        XCTAssertThrowsError(try firewall.verified())
    }

    func testPFRejectsReorderedFilterAndChangedAnchorContents() throws {
        let output = PFOutput()
        let firewall = try prepareFirewall(output)
        let originalRoot = output.root
        output.root = "anchor \"com.apple/*\" all\n" + originalRoot
        XCTAssertThrowsError(try firewall.verified())

        output.root = originalRoot
        output.anchor = "block drop out quick all\n"
        XCTAssertThrowsError(try firewall.verified())
    }

    private func writeHappPreferences(_ values: [String: String], home: URL) throws {
        let preferences = home.appendingPathComponent("Library/Preferences", isDirectory: true)
        try FileManager.default.createDirectory(at: preferences, withIntermediateDirectories: true)
        let data = try PropertyListSerialization.data(fromPropertyList: values, format: .binary, options: 0)
        try data.write(to: preferences.appendingPathComponent("com.happ.plist"))
    }

    private func temporaryDirectory() throws -> URL {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        addTeardownBlock { try FileManager.default.removeItem(at: directory) }
        return directory
    }

    private func prepareFirewall(_ output: PFOutput) throws -> PFController {
        let directory = try temporaryDirectory()
        let firewall = PFController(directory: directory, run: output.run)
        let pin = HappPin(serverID: "fixture-server", processID: 42, processBirth: 123,
                          peers: [Peer(host: "192.0.2.10", port: 443)], tunnelInterface: "utun9")
        try firewall.setAccess(pin: pin, allowed: false)
        return firewall
    }

    private final class PFOutput {
        // Shortened synthetic pfctl output. The endpoint is in TEST-NET-1.
        var info = "Status: Enabled for 0 days 00:01:07            Debug: Urgent\n"
        var root = """
        scrub in all fragment reassemble
        anchor "com.melevate.ClaudeGuard" quick all
        anchor "com.apple/*" all

        """
        var interfaces = "lo0 (skip)\nen0\nutun9\n"
        var anchor = """
        pass out quick inet proto tcp from any to 192.0.2.10 port = 443 user = 0 flags any no state
        block drop out quick all

        """

        func run(_ executable: String, _ arguments: [String], _: Bool) throws -> String {
            XCTAssertEqual(executable, "/sbin/pfctl")
            switch arguments {
            case ["-s", "info"]: return info
            case ["-s", "rules"]: return root
            case ["-a", FirewallRules.anchor, "-s", "rules"]: return anchor
            case ["-v", "-s", "Interfaces"]: return interfaces
            case ["-s", "References"], ["-F", "states"]: return ""
            default:
                let candidate = URL(fileURLWithPath: try XCTUnwrap(arguments.last))
                XCTAssertEqual(candidate.lastPathComponent, "anchor.candidate")
                let load = ["-a", FirewallRules.anchor, "-f"]
                let action = Array(arguments.dropLast())
                XCTAssertTrue(action == load || action == ["-n"] + load)
                return ""
            }
        }
    }
}
