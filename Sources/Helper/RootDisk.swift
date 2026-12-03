import Foundation
import Darwin

enum RootDisk {
    static let directory = URL(fileURLWithPath: FirewallConstants.dataPath)
    static let stateURL = directory.appendingPathComponent("firewall-state.json")
    static let installationURL = directory.appendingPathComponent("installation.json")

    static func write(_ data: Data, to destination: URL, mode: Int = 0o600) throws {
        try FileManager.default.createDirectory(at: destination.deletingLastPathComponent(), withIntermediateDirectories: true)
        let temp = destination.deletingLastPathComponent().appendingPathComponent(".guard-" + UUID().uuidString)
        guard FileManager.default.createFile(atPath: temp.path, contents: data, attributes: [.posixPermissions: mode]) else {
            throw FirewallFailure.command("Не удалось сохранить конфигурацию firewall")
        }
        let handle = try FileHandle(forWritingTo: temp)
        try handle.synchronize(); try handle.close()
        guard rename(temp.path, destination.path) == 0 else {
            try? FileManager.default.removeItem(at: temp)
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
            throw FirewallFailure.command("\(URL(fileURLWithPath: path).lastPathComponent): \(output.trimmingCharacters(in: .whitespacesAndNewlines).suffix(500))")
        }
        return output.components(separatedBy: .newlines).filter {
            !$0.hasPrefix("No ALTQ support") && !$0.hasPrefix("ALTQ related functions disabled")
        }.joined(separator: "\n")
    }
}
