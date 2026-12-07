import Foundation
import XCTest
@testable import GuardCore

final class ReleaseCheckTests: XCTestCase {
    func testComparesVersionComponentsAsNumbers() throws {
        let newer = try check("v0.10.0")
        XCTAssertEqual(newer, .update(version: "0.10.0", url: URL(
            string: "https://github.com/MelevaTe/claude-guard/releases/tag/v0.10.0"
        )!))
        XCTAssertEqual(try check("0.4.19"), .upToDate)
        XCTAssertEqual(try check("v0.4.18"), .upToDate)
    }

    func testDistinguishesUnpublishedReleaseFromAnUnavailableCheck() throws {
        XCTAssertEqual(try ReleaseCheck.result(installedVersion: "0.4.19", status: 404, data: Data()), .noRelease)
        XCTAssertEqual(try check("v0.5.0-rc.1", prerelease: true), .noRelease)
        XCTAssertThrowsError(try check("v0.5.0/elsewhere"))
        XCTAssertThrowsError(try ReleaseCheck.result(installedVersion: "0.4.19", status: 403, data: Data()))
    }

    private func check(_ tag: String, prerelease: Bool = false) throws -> ReleaseCheck {
        let data = try JSONSerialization.data(withJSONObject: [
            "tag_name": tag, "draft": false, "prerelease": prerelease
        ])
        return try ReleaseCheck.result(installedVersion: "0.4.19", status: 200, data: data)
    }
}
