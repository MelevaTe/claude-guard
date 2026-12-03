import Foundation

enum HealthTiming {
    static let countryInterval: TimeInterval = 15
    static let staleAfter: TimeInterval = 60
    static func mayKeepVerifiedSession(checkedAt: Date?, now: Date, sameSession: Bool, allowed: Bool) -> Bool {
        guard allowed, sameSession, let checkedAt else { return false }
        let age = now.timeIntervalSince(checkedAt)
        return age >= 0 && age < staleAfter
    }
    static func retryDelay(attempt: Int) -> TimeInterval { min(15, 2 * pow(2, Double(min(max(attempt - 1, 0), 3)))) }
}

struct CountryEvidence {
    let provider: String
    let country: String?
    let ip: String?
    let failure: String?
    var proxyConnectionFailed = false

    static func decode(provider: String, status: Int, data: Data, trace: Bool = false) -> CountryEvidence {
        guard status == 200 else {
            return CountryEvidence(provider: provider, country: nil, ip: nil, failure: "HTTP \(status)")
        }
        var country: String?
        var ip: String?
        if trace {
            let lines = String(decoding: data, as: UTF8.self).split(whereSeparator: \.isNewline)
            country = lines.first { $0.hasPrefix("loc=") }.map { String($0.dropFirst(4)) }
            ip = lines.first { $0.hasPrefix("ip=") }.map { String($0.dropFirst(3)) }
        } else if let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
            country = object[provider == "IP.SB" ? "country_code" : "country"] as? String
            ip = object["ip"] as? String
        }
        guard let country, country.range(of: "^[A-Z]{2}$", options: .regularExpression) != nil,
              let ip, FirewallRules.isNumericAddress(ip) else {
            return CountryEvidence(provider: provider, country: nil, ip: nil, failure: "неверный ответ")
        }
        return CountryEvidence(provider: provider, country: country, ip: ip, failure: nil)
    }
}

enum CountryCheckFailure: LocalizedError {
    case unexpectedCountry(String)
    case unavailable(String)
    case noEvidence(String)
    case proxyUnavailable(String)
    var errorDescription: String? {
        switch self {
        case .unexpectedCountry(let reason), .unavailable(let reason), .noEvidence(let reason),
             .proxyUnavailable(let reason): return reason
        }
    }
}

enum CountryConsensus {
    static func verify(_ evidence: [CountryEvidence], expected: String) throws -> String {
        // A known different country is never treated as an ordinary timeout.
        if let mismatch = evidence.first(where: { $0.country != nil && $0.country != expected }) {
            throw CountryCheckFailure.unexpectedCountry("\(mismatch.provider): страна \(mismatch.country ?? "?") вместо \(expected)")
        }
        let confirmed = evidence.filter { $0.country == expected && $0.failure == nil && $0.ip != nil }
        guard Set(confirmed.map(\.provider)).count >= 2, let ip = confirmed.first?.ip else {
            let details = evidence.map { "\($0.provider): \($0.failure ?? $0.country ?? "нет ответа")" }.joined(separator: "; ")
            if Set(evidence.map(\.provider)).count >= 2,
               evidence.allSatisfy({ $0.country == nil && $0.proxyConnectionFailed }) {
                throw CountryCheckFailure.proxyUnavailable(details)
            }
            if evidence.allSatisfy({ $0.country == nil }) { throw CountryCheckFailure.noEvidence(details) }
            throw CountryCheckFailure.unavailable(details)
        }
        return ip
    }
}
