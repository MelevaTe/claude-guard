import Foundation
import XCTest
@testable import GuardCore

final class GuardTrialSummaryTests: XCTestCase {
    private let start = Date(timeIntervalSinceReferenceDate: 700_000_000)

    func testKeepsObservedConfirmationThroughLockAndServiceError() throws {
        var observation = GuardTrialObservation()
        let deadline = start.addingTimeInterval(45)
        XCTAssertNil(observation.observe(active(deadline: deadline), at: start))
        var allowed = active(deadline: deadline)
        allowed.mode = .allowed
        allowed.country = "CA"
        allowed.checkedAt = start.addingTimeInterval(2)
        XCTAssertNil(observation.observe(allowed, at: start.addingTimeInterval(3)))
        XCTAssertNil(observation.observe(active(deadline: deadline), at: start.addingTimeInterval(4)))
        var error = off
        error.mode = .error
        XCTAssertNil(observation.observe(error, at: start.addingTimeInterval(45)))
        let result = try XCTUnwrap(observation.observe(off, at: start.addingTimeInterval(46)))
        XCTAssertEqual(result.firstConfirmationAt, start.addingTimeInterval(3))
        XCTAssertEqual(result.observedSeconds, 45)
        XCTAssertTrue(result.offObservedAfterDeadline)
        XCTAssertEqual(try JSONDecoder().decode(GuardTrialSummary.self, from: JSONEncoder().encode(result)), result)
        XCTAssertNil(observation.observe(off, at: start.addingTimeInterval(47)))
    }

    func testIgnoresUnverifiedAndDifferentTrials() throws {
        var observation = GuardTrialObservation()
        let deadline = start.addingTimeInterval(45)
        XCTAssertNil(observation.observe(active(deadline: deadline), at: start))
        var different = active(deadline: deadline.addingTimeInterval(5))
        different.mode = .allowed
        different.country = "CA"
        different.checkedAt = start
        different.rulesVerified = false
        XCTAssertNil(observation.observe(different, at: start.addingTimeInterval(5)))
        let result = try XCTUnwrap(observation.observe(off, at: start.addingTimeInterval(8)))
        XCTAssertNil(result.firstConfirmationAt)
        XCTAssertEqual(result.observedSeconds, 3)
        XCTAssertFalse(result.offObservedAfterDeadline)

        XCTAssertNil(observation.observe(active(deadline: deadline), at: start))
        var continuous = active(deadline: deadline)
        continuous.trialDeadline = nil
        XCTAssertNil(observation.observe(continuous, at: start.addingTimeInterval(2)))
        XCTAssertNil(observation.observe(off, at: start.addingTimeInterval(3)))
    }

    private var off: FirewallStatus {
        FirewallStatus(mode: .off, enabled: false, reason: "", rulesVerified: false)
    }

    private func active(deadline: Date) -> FirewallStatus {
        FirewallStatus(mode: .locked, enabled: true, reason: "", rulesVerified: true,
                       selectedCountry: "CA", trialDeadline: deadline)
    }
}
