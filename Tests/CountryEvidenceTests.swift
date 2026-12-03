import XCTest
@testable import GuardCore

final class CountryEvidenceTests: XCTestCase {
    func testSharedProxyFailureIsDistinctFromMissingCountryEvidence() {
        let first = CountryEvidence(provider: "first", country: nil, ip: nil, failure: "proxy", proxyConnectionFailed: true)
        let second = CountryEvidence(provider: "second", country: nil, ip: nil, failure: "proxy", proxyConnectionFailed: true)
        let timeout = CountryEvidence(provider: "second", country: nil, ip: nil, failure: "timeout")
        XCTAssertThrowsError(try CountryConsensus.verify([first, second], expected: "DE")) { error in
            guard case CountryCheckFailure.proxyUnavailable = error else { return XCTFail("Expected shared proxy failure") }
        }
        XCTAssertThrowsError(try CountryConsensus.verify([first, timeout], expected: "DE")) { error in
            guard case CountryCheckFailure.noEvidence = error else { return XCTFail("Expected missing evidence") }
        }
        XCTAssertThrowsError(try CountryConsensus.verify([first, trace("US")], expected: "DE")) { error in
            guard case CountryCheckFailure.unexpectedCountry = error else { return XCTFail("Expected country mismatch") }
        }
    }
    func json(_ country: String, status: Int = 200) -> CountryEvidence {
        .decode(provider: "country.is", status: status, data: Data("{\"country\":\"\(country)\",\"ip\":\"203.0.113.4\"}".utf8))
    }
    func trace(_ country: String) -> CountryEvidence {
        .decode(provider: "Cloudflare", status: 200, data: Data("ip=203.0.113.4\nloc=\(country)\n".utf8), trace: true)
    }
    func testTwoIndependentGermanResponsesAreRequired() throws {
        XCTAssertEqual(try CountryConsensus.verify([json("DE"), trace("DE")], expected: "DE"), "203.0.113.4")
        XCTAssertThrowsError(try CountryConsensus.verify([json("DE")], expected: "DE"))
        XCTAssertThrowsError(try CountryConsensus.verify([json("DE"), json("DE")], expected: "DE"))
    }
    func testTimeoutCanNeverGrantAccessAndHealthyRetryCan() throws {
        let timeout = CountryEvidence(provider: "Cloudflare", country: nil, ip: nil, failure: "NSURLErrorDomain -1001")
        XCTAssertThrowsError(try CountryConsensus.verify([json("DE"), timeout], expected: "DE")) { error in
            guard case CountryCheckFailure.unavailable(let reason) = error else { return XCTFail("Wrong failure") }
            XCTAssertTrue(reason.contains("-1001"))
        }
        XCTAssertNoThrow(try CountryConsensus.verify([json("DE"), trace("DE")], expected: "DE"))
    }

    func testFallbackStillRequiresTwoConfirmationsAndNoContradiction() throws {
        let timeout = CountryEvidence(provider: "Cloudflare", country: nil, ip: nil, failure: "timeout")
        let fallback = CountryEvidence.decode(provider: "IP.SB", status: 200,
            data: Data("{\"country_code\":\"DE\",\"country\":\"Germany\",\"ip\":\"203.0.113.4\"}".utf8))
        XCTAssertNoThrow(try CountryConsensus.verify([json("DE"), timeout, fallback], expected: "DE"))
        XCTAssertThrowsError(try CountryConsensus.verify([timeout, fallback], expected: "DE"))
        XCTAssertThrowsError(try CountryConsensus.verify([json("DE"), trace("US"), fallback], expected: "DE"))
    }
    func testKnownNonGermanCountryIsRejectedEvenIfOtherProviderTimedOut() {
        let timeout = CountryEvidence(provider: "Cloudflare", country: nil, ip: nil, failure: "timeout")
        XCTAssertThrowsError(try CountryConsensus.verify([json("RU"), timeout], expected: "DE")) { error in
            guard case CountryCheckFailure.unexpectedCountry(let reason) = error else { return XCTFail("Wrong failure") }
            XCTAssertTrue(reason.contains("RU"))
        }
        XCTAssertThrowsError(try CountryConsensus.verify([json("DE"), trace("US")], expected: "DE"))
    }
    func testHTTPAndMalformedResponsesAreNotCountryEvidence() {
        for evidence in [json("DE", status: 429), json("DE", status: 503),
                         CountryEvidence.decode(provider: "country.is", status: 200, data: Data("<html>DE</html>".utf8)),
                         CountryEvidence.decode(provider: "country.is", status: 200, data: Data("{\"country\":\"DE\",\"ip\":\"invalid\"}".utf8))] {
            XCTAssertNil(evidence.country)
            XCTAssertNotNil(evidence.failure)
            XCTAssertThrowsError(try CountryConsensus.verify([evidence, trace("DE")], expected: "DE"))
        }
    }
    func testCountryLeaseCannotCoverChangedSessionExpiredMissingOrFutureProof() {
        let now = Date(timeIntervalSince1970: 10_000)
        XCTAssertTrue(HealthTiming.mayKeepVerifiedSession(checkedAt: now.addingTimeInterval(-59), now: now, sameSession: true, allowed: true))
        for date in [nil, now.addingTimeInterval(-60), now.addingTimeInterval(-100), now.addingTimeInterval(1)] {
            XCTAssertFalse(HealthTiming.mayKeepVerifiedSession(checkedAt: date, now: now, sameSession: true, allowed: true))
        }
        XCTAssertFalse(HealthTiming.mayKeepVerifiedSession(checkedAt: now, now: now, sameSession: false, allowed: true))
        XCTAssertFalse(HealthTiming.mayKeepVerifiedSession(checkedAt: now, now: now, sameSession: true, allowed: false))
    }
    func testRetriesBackOffWithoutOverflowAndStatusTTLIncludesCheckTimeout() {
        XCTAssertEqual([0, 1, 2, 3, 4, 1000].map(HealthTiming.retryDelay), [2, 2, 4, 8, 15, 15])
        XCTAssertGreaterThan(HealthTiming.staleAfter, HealthTiming.countryInterval + 6)
    }
    func testLossOfBothCountryChecksIsDistinctFromOneUnavailableProvider() {
        let first = CountryEvidence(provider: "first", country: nil, ip: nil, failure: "timeout")
        let second = CountryEvidence(provider: "second", country: nil, ip: nil, failure: "timeout")
        XCTAssertThrowsError(try CountryConsensus.verify([first, second], expected: "DE")) { error in
            guard case CountryCheckFailure.noEvidence = error else { return XCTFail("Expected total loss of country evidence") }
        }
    }
    func testCountryChoiceNeverFallsBackToGermany() throws {
        XCTAssertEqual(try CountryConsensus.verify([json("NL"), trace("NL")], expected: "NL"), "203.0.113.4")
        XCTAssertThrowsError(try CountryConsensus.verify([json("DE"), trace("DE")], expected: "NL")) { error in
            guard case CountryCheckFailure.unexpectedCountry = error else { return XCTFail("Expected country mismatch") }
        }
        XCTAssertThrowsError(try CountryConsensus.verify([json("NL"), trace("DE")], expected: "NL"))
    }

    func testHappSuggestionUsesLocalLabelAndTreatsMultipleFlagsAsAmbiguous() {
        XCTAssertEqual(CountryCatalog.suggestion(from: "Германия"), "DE")
        XCTAssertEqual(CountryCatalog.suggestion(from: "🇳🇱 Amsterdam · 02"), "NL")
        XCTAssertEqual(CountryCatalog.flag("NL"), "🇳🇱")
        XCTAssertNil(CountryCatalog.suggestion(from: "🇳🇱 → 🇩🇪"))
        XCTAssertNil(CountryCatalog.suggestion(from: "Fast automatic"))
    }
}
