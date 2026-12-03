import Foundation
import CFNetwork
#if SWIFT_PACKAGE
import GuardProcessIdentity
#endif

struct VerifiedExit {
    let ip: String
    let country: String
}

enum HappMonitor {
    static func command(_ executable: String, _ arguments: [String]) throws -> String {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: executable)
        process.arguments = arguments
        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = FileHandle.nullDevice
        try process.run()
        let timer = DispatchWorkItem { if process.isRunning { process.terminate() } }
        DispatchQueue.global().asyncAfter(deadline: .now() + 4, execute: timer)
        defer { timer.cancel() }
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        guard process.terminationStatus == 0 else { throw GuardError.unavailable("Не удалось прочитать состояние HAPP") }
        return String(decoding: data, as: UTF8.self)
    }

    private static func preferences(home: URL) throws -> [String: Any] {
        let preferences = home.appendingPathComponent("Library/Preferences/com.happ.plist")
        let data = try Data(contentsOf: preferences)
        return try PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any] ?? [:]
    }

    static func selectedServer(home: URL) throws -> String {
        let values = try preferences(home: home)
        guard let serverID = values["Preferences.lastServerGuid"] as? String, !serverID.isEmpty else {
            throw GuardError.unavailable("Не удалось определить выбранный сервер HAPP")
        }
        return serverID
    }

    static func selectedServerName(home: URL, serverID: String) -> String? {
        guard let values = try? preferences(home: home),
              values["Preferences.lastServerGuid"] as? String == serverID,
              let name = values["Preferences.lastServerName"] as? String,
              !name.contains("://") else { return nil }
        let title = name.split(whereSeparator: \.isWhitespace).joined(separator: " ")
        return title.isEmpty ? nil : String(title.prefix(80))
    }

    static func capturePin(home: URL = FileManager.default.homeDirectoryForCurrentUser,
                           permitNoConnections: Bool = false, includeConnecting: Bool = false) throws -> HappPin {
        let serverID = try selectedServer(home: home)
        let pids = try command("/usr/bin/pgrep", ["-x", "xray"]).split(whereSeparator: \.isNewline).compactMap { Int32($0) }
        guard pids.count == 1, let pid = pids.first else {
            throw GuardError.unavailable("Нужен один работающий Xray в HAPP")
        }
        let path = try command("/bin/ps", ["-p", String(pid), "-o", "comm="]).trimmingCharacters(in: .whitespacesAndNewlines)
        guard path.hasPrefix("/Applications/Happ.app/Contents/MacOS/core/") else {
            throw GuardError.unavailable("Сетевое ядро не принадлежит HAPP")
        }
        let birth = cg_process_birth(pid)
        let routes = try command("/sbin/route", ["-n", "get", "1.1.1.1"])
        guard let interface = routes.components(separatedBy: .newlines).first(where: { $0.contains("interface:") })?
            .components(separatedBy: ":").last?.trimmingCharacters(in: .whitespaces), interface.hasPrefix("utun") else {
            throw GuardError.unavailable("Туннель HAPP отключён")
        }
        var peers = Set<Peer>()
        let sockets = try command("/usr/sbin/netstat", ["-anv", "-p", "tcp"])
        for line in sockets.components(separatedBy: .newlines) {
            let fields = line.split(whereSeparator: \.isWhitespace).map(String.init)
            guard fields.count > 6, fields.contains("xray:\(pid)"),
                  fields[5] == "ESTABLISHED" || (includeConnecting && fields[5] == "SYN_SENT") else { continue }
            let remote = fields[4]
            guard let dot = remote.lastIndex(of: "."), let port = UInt16(remote[remote.index(after: dot)...]) else { continue }
            let peer = Peer(host: String(remote[..<dot]), port: port)
            if !peer.isLoopback && !peer.host.hasPrefix("169.254.") { peers.insert(peer) }
        }
        let pin = HappPin(serverID: serverID, processID: pid, processBirth: birth, peers: peers, tunnelInterface: interface)
        guard pin.isUsable || (permitNoConnections && pin.processBirth > 0 && pin.peers.isEmpty) else { throw GuardError.unavailable("HAPP ещё не установил соединение с сервером") }
        return pin
    }

    static func sameIdentity(_ current: HappPin, _ approved: HappPin) -> Bool {
        current.serverID == approved.serverID && current.processID == approved.processID
            && current.processBirth == approved.processBirth && current.tunnelInterface == approved.tunnelInterface
    }

    static func approvalPin(home: URL) throws -> HappPin {
        let observed = try capturePin(home: home, includeConnecting: true)
        guard try selectedServer(home: home) == observed.serverID,
              cg_process_birth(observed.processID) == observed.processBirth else {
            throw GuardError.unavailable("HAPP переключился во время проверки")
        }
        return observed
    }
    static func sameRoute(_ current: HappPin, approved: HappPin) -> Bool {
        sameIdentity(current, approved) && current.peers.isSubset(of: approved.peers)
    }

    static func verifyCountry(_ expected: String) async throws -> VerifiedExit {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.timeoutIntervalForRequest = 4
        configuration.timeoutIntervalForResource = 6
        configuration.httpCookieStorage = nil
        configuration.urlCredentialStorage = nil
        configuration.urlCache = nil
        configuration.connectionProxyDictionary = [
            kCFNetworkProxiesHTTPEnable as String: 1,
            kCFNetworkProxiesHTTPProxy as String: "127.0.0.1",
            kCFNetworkProxiesHTTPPort as String: Int(GuardConstants.happPort),
            kCFNetworkProxiesHTTPSEnable as String: 1,
            kCFNetworkProxiesHTTPSProxy as String: "127.0.0.1",
            kCFNetworkProxiesHTTPSPort as String: Int(GuardConstants.happPort)
        ]
        let session = URLSession(configuration: configuration)
        defer { session.invalidateAndCancel() }
        async let country = evidence(session: session, provider: "country.is", url: "https://api.country.is/", trace: false)
        async let trace = evidence(session: session, provider: "Cloudflare", url: "https://www.cloudflare.com/cdn-cgi/trace", trace: true)
        let results = await [country, trace]
        let ip: String
        do {
            ip = try CountryConsensus.verify(results, expected: expected)
        } catch CountryCheckFailure.unavailable, CountryCheckFailure.noEvidence {
            let fallback = await evidence(session: session, provider: "IP.SB", url: "https://api.ip.sb/geoip", trace: false)
            ip = try CountryConsensus.verify(results + [fallback], expected: expected)
        }
        return VerifiedExit(ip: ip, country: expected)
    }

    private static func evidence(session: URLSession, provider: String, url: String, trace: Bool) async -> CountryEvidence {
        do {
            var request = URLRequest(url: URL(string: url)!)
            request.cachePolicy = .reloadIgnoringLocalCacheData
            let (data, response) = try await session.data(for: request)
            return CountryEvidence.decode(provider: provider, status: (response as? HTTPURLResponse)?.statusCode ?? 0,
                                          data: data, trace: trace)
        } catch {
            let ns = error as NSError
            let proxyConnectionFailed = ns.domain == kCFErrorDomainCFNetwork as String
                && (ns.code == CFNetworkErrors.cfErrorHTTPProxyConnectionFailure.rawValue
                    || ns.code == CFNetworkErrors.cfErrorHTTPSProxyConnectionFailure.rawValue)
            return CountryEvidence(provider: provider, country: nil, ip: nil,
                                   failure: "\(ns.domain) \(ns.code)", proxyConnectionFailed: proxyConnectionFailed)
        }
    }
}
