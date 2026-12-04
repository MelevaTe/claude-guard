import Foundation
import XCTest
@testable import GuardCore

final class HelperInstallTransactionTests: XCTestCase {
    private final class Installation {
        var registered: Bool
        var files: [String]
        var steps: [String] = []
        var failures: Set<String> = []

        init(hasPrevious: Bool = true) {
            registered = hasPrevious
            files = hasPrevious ? ["old registration", "old helper", "old plist"] : []
        }

        func replace() throws {
            let previous = files
            try HelperInstallTransaction.replace(wasRegistered: registered, stop: {
                try self.record("stop")
                self.registered = false
            }, start: {
                // launchd may have registered the new job even if bootstrap returns an error.
                self.registered = true
                try self.record(self.files == previous ? "restart old" : "start new")
            }, write: {
                self.files = ["new registration"]
                try self.record("write")
                self.files += ["new helper", "new plist"]
            }, restore: {
                self.steps.append("restore")
                if self.failures.contains("restore") { return ["helper could not be restored"] }
                self.files = previous
                return []
            }, verifyNew: {
                try self.record("verify new")
            }, verifyPrevious: {
                try self.record("verify old")
            })
        }

        func record(_ step: String) throws {
            steps.append(step)
            if failures.contains(step) { throw FirewallFailure.command(step + " failed") }
        }
    }

    func testHealthyUpgradeOnlyCommitsAfterReadinessCheck() throws {
        let install = Installation()
        try install.replace()
        XCTAssertTrue(install.registered)
        XCTAssertEqual(install.files, ["new registration", "new helper", "new plist"])
        XCTAssertEqual(install.steps, ["stop", "write", "start new", "verify new"])
    }

    func testFailedBootstrapRestoresAndVerifiesPreviousInstallation() {
        let install = Installation()
        install.failures = ["start new"]
        XCTAssertThrowsError(try install.replace()) { error in
            XCTAssertTrue(error.localizedDescription.contains("start new failed"))
            XCTAssertTrue(error.localizedDescription.contains("Прежняя служба восстановлена и отвечает"))
        }
        XCTAssertTrue(install.registered)
        XCTAssertEqual(install.files, ["old registration", "old helper", "old plist"])
        XCTAssertEqual(install.steps, ["stop", "write", "start new", "stop", "restore", "restart old", "verify old"])
    }

    func testFirstInstallWithNoXPCReplyLeavesNoNewFilesOrJob() {
        let install = Installation(hasPrevious: false)
        install.failures = ["verify new"]
        XCTAssertThrowsError(try install.replace())
        XCTAssertFalse(install.registered)
        XCTAssertEqual(install.files, [])
        XCTAssertEqual(install.steps, ["write", "start new", "verify new", "stop", "restore"])
    }

    func testPartialWriteRestoresBeforeRestartingOldService() {
        let install = Installation()
        install.failures = ["write"]
        XCTAssertThrowsError(try install.replace())
        XCTAssertTrue(install.registered)
        XCTAssertEqual(install.files, ["old registration", "old helper", "old plist"])
        XCTAssertEqual(install.steps, ["stop", "write", "restore", "restart old", "verify old"])
    }

    func testFailedOldReadinessReportsBothFailures() {
        let install = Installation()
        install.failures = ["verify new", "verify old"]
        XCTAssertThrowsError(try install.replace()) { error in
            XCTAssertTrue(error.localizedDescription.contains("verify new failed"))
            XCTAssertTrue(error.localizedDescription.contains("verify old failed"))
        }
        XCTAssertEqual(install.files, ["old registration", "old helper", "old plist"])
        XCTAssertEqual(install.steps, ["stop", "write", "start new", "verify new", "stop", "restore", "restart old", "verify old"])
    }

    func testIncompleteFileRestoreDoesNotRestartWithMixedFiles() {
        let install = Installation()
        install.failures = ["verify new", "restore"]
        XCTAssertThrowsError(try install.replace()) { error in
            XCTAssertTrue(error.localizedDescription.contains("verify new failed"))
            XCTAssertTrue(error.localizedDescription.contains("helper could not be restored"))
        }
        XCTAssertFalse(install.registered)
        XCTAssertEqual(install.steps, ["stop", "write", "start new", "verify new", "stop", "restore"])
    }
}
