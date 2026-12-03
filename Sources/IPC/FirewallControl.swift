import Foundation

enum FirewallConstants {
    static let helperRevision = 19
    static let service = "com.melevate.ClaudeGuard.Helper"
    static let helperPath = "/Library/PrivilegedHelperTools/" + service
    static let dataPath = "/Library/Application Support/ClaudeGuard"
    static let launchPlist = "/Library/LaunchDaemons/" + service + ".plist"
}

@objc(CGFirewallControl)
protocol FirewallControl {
    func selectCountry(_ code: String, reply: @escaping (Data) -> Void)
    func checkNetwork(reply: @escaping (Data) -> Void)
    func diagnostics(reply: @escaping (Data) -> Void)
    func status(reply: @escaping (Data) -> Void)
    func enable(reply: @escaping (Data) -> Void)
    func approveHappServer(_ candidateID: String, reply: @escaping (Data) -> Void)
    func testHealthExpiry(reply: @escaping (Data) -> Void)
    func testHealthFailure(reply: @escaping (Data) -> Void)
    func trial45(reply: @escaping (Data) -> Void)
    func trial(reply: @escaping (Data) -> Void)
    func expireTrial(_ id: String, reply: @escaping (Data) -> Void)
    func block(reply: @escaping (Data) -> Void)
    func disable(reply: @escaping (Data) -> Void)
}

enum GuardError: LocalizedError {
    case unavailable(String)
    var errorDescription: String? { if case let .unavailable(message) = self { return message }; return nil }
}
