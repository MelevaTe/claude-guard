import XCTest
@testable import GuardCore

final class FirewallRequestTests: XCTestCase {
    func testExistingCLIOptionsMapToTheirCommands() throws {
        let options: [(String, FirewallRequest)] = [
            ("--status", .status),
            ("--check-network", .checkNetwork),
            ("--diagnostics", .diagnostics),
            ("--enable", .enable),
            ("--test-health-expiry", .testHealthExpiry),
            ("--test-health-failure", .testHealthFailure),
            ("--trial", .trial),
            ("--trial-45", .trial45),
            ("--disable", .disable)
        ]
        for (option, command) in options {
            XCTAssertEqual(try FirewallRequest(cliOption: option, argument: nil), command, option)
        }
    }

    func testSelectCountryRequiresAndPreservesArgument() throws {
        XCTAssertEqual(try FirewallRequest(cliOption: "--select-country", argument: "DE"), .selectCountry("DE"))
        XCTAssertThrowsError(try FirewallRequest(cliOption: "--select-country", argument: nil)) { error in
            XCTAssertTrue(error is FirewallCommandNotSent)
        }
    }

    func testUnknownOptionIsNeverTreatedAsStatus() throws {
        XCTAssertNil(try FirewallRequest(cliOption: "--stauts", argument: nil))
        XCTAssertNil(try FirewallRequest(cliOption: "--preview", argument: nil))
    }

    func testStatusAndActionTimeoutsAreUnchanged() {
        XCTAssertEqual(FirewallRequest.status.replyTimeout, 2)
        XCTAssertEqual(FirewallRequest.trial45.replyTimeout, 25)
        XCTAssertEqual(FirewallRequest.approveHappServer(UUID()).replyTimeout, 25)
    }
}
