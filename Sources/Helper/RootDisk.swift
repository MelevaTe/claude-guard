import Foundation
import Darwin

enum RootDisk {
    static let directory = URL(fileURLWithPath: FirewallConstants.dataPath)
    static let stateURL = directory.appendingPathComponent("firewall-state.json")
    static let installationURL = directory.appendingPathComponent("installation.json")
    // Keep this inode across uninstall so old watchdogs and newly started helpers
    // always coordinate on the same lock.
    private static let operationLock = URL(fileURLWithPath: "/private/var/run/com.melevate.ClaudeGuard.pf.lock")
    private static let installationLock = URL(fileURLWithPath: "/private/var/run/com.melevate.ClaudeGuard.install.lock")

    static func withPFOperation<T>(_ operation: () throws -> T) throws -> T {
        try PFOperationLock.withLock(at: operationLock, operation)
    }

    static func withInstallation<T>(_ operation: () throws -> T) throws -> T {
        try PFOperationLock.withLock(at: installationLock, operation)
    }

    static func write(_ data: Data, to destination: URL, mode: Int = 0o600) throws {
        try FileManager.default.createDirectory(at: destination.deletingLastPathComponent(), withIntermediateDirectories: true)
        let temp = destination.deletingLastPathComponent().appendingPathComponent(".guard-" + UUID().uuidString)
        guard FileManager.default.createFile(atPath: temp.path, contents: data, attributes: [.posixPermissions: mode]) else {
            throw FirewallFailure.command("Не удалось сохранить конфигурацию firewall")
        }
        defer { try? FileManager.default.removeItem(at: temp) }
        let handle = try FileHandle(forWritingTo: temp)
        do { try handle.synchronize() }
        catch {
            try? handle.close()
            throw error
        }
        try handle.close()
        guard rename(temp.path, destination.path) == 0 else {
            throw FirewallFailure.command("Не удалось обновить конфигурацию firewall")
        }
    }
    static func save<T: Encodable>(_ value: T, to destination: URL) throws {
        try write(JSONEncoder().encode(value), to: destination)
    }
    static func load<T: Decodable>(_ type: T.Type, from source: URL) throws -> T {
        try JSONDecoder().decode(type, from: Data(contentsOf: source))
    }
}

struct HelperInstallation: Codable {
    let uid: UInt32
    let username: String
    let home: String
    let clientRequirement: String
}

struct PersistentFirewall: Codable {
    var selectedCountry: String? = nil
    var enabled = false
    var pin: HappPin?
    var pfToken: String?
    var bootID: String?
    var trialID: UUID?
    var trialDeadline: Date?
    var disableID: UUID? = nil
    var trialStartedAt: Date? = nil
    var trialFirstConfirmationAt: Date? = nil
    var lastTrialSummary: GuardTrialSummary? = nil

    func isExpiredTrial(_ id: UUID, now: Date = Date()) -> Bool {
        enabled && trialID == id && (trialDeadline.map { $0 <= now } ?? false)
    }

    func disabled(endingTrial end: GuardTrialEnd, at now: Date) -> PersistentFirewall {
        var result = PersistentFirewall(selectedCountry: selectedCountry, disableID: UUID(),
                                        lastTrialSummary: lastTrialSummary)
        if enabled, trialID != nil, let deadline = trialDeadline, let startedAt = trialStartedAt {
            result.lastTrialSummary = GuardTrialSummary(firstObservedAt: startedAt, offObservedAt: now,
                                                        deadline: deadline, firstConfirmationAt: trialFirstConfirmationAt,
                                                        end: end)
        }
        return result
    }
}

enum TrialRecovery {
    static func expire(_ trial: UUID, withLock: (() throws -> Bool) throws -> Bool,
                       loadState: @escaping () throws -> PersistentFirewall, now: @escaping () -> Date = Date.init,
                       disable: @escaping (inout PersistentFirewall) throws -> Void) throws -> Bool {
        try withLock {
            guard var state = try? loadState(), state.isExpiredTrial(trial, now: now()) else { return false }
            try disable(&state)
            return true
        }
    }
}

enum RootCommand {
    static func run(_ path: String, _ arguments: [String], acceptFailure: Bool = false) throws -> String {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: path)
        process.arguments = arguments
        process.environment = ["PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LANG": "en_US.UTF-8"]
        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = pipe
        try process.run()
        let timer = DispatchWorkItem { if process.isRunning { process.terminate() } }
        DispatchQueue.global().asyncAfter(deadline: .now() + 8, execute: timer)
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit(); timer.cancel()
        let output = String(decoding: data, as: UTF8.self)
        guard acceptFailure || process.terminationStatus == 0 else {
            throw FirewallFailure.process(exitCode: process.terminationStatus,
                message: "\(URL(fileURLWithPath: path).lastPathComponent): \(output.trimmingCharacters(in: .whitespacesAndNewlines).suffix(500))")
        }
        return output.components(separatedBy: .newlines).filter {
            !$0.hasPrefix("No ALTQ support") && !$0.hasPrefix("ALTQ related functions disabled")
        }.joined(separator: "\n")
    }
}
