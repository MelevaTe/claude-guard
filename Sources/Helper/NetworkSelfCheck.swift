import Foundation
import Darwin

enum NetworkSelfCheck {
    static func run(tunnel: String, expectedCountry: String) async -> [NetworkCheck] {
        async let system = Task.detached { systemExit(expectedCountry: expectedCountry) }.value
        async let direct = Task.detached { FirewallRules.probes.map(checkDirect) }.value
        async let dns = Task.detached { checkDNS(tunnel: tunnel) }.value
        return await [system] + direct + [dns]
    }

    static func systemExit(expectedCountry: String) -> NetworkCheck {
        let title = "Системный выход"
        do {
            // -q must be first: ignore local curl config. Use the system resolver
            // and the kernel route rather than the HAPP HTTP proxy.
            let response = try RootCommand.run("/usr/bin/curl", [
                "-q", "--proxy", "", "--noproxy", "*", "--silent", "--show-error",
                "--fail", "--connect-timeout", "3", "--max-time", "5", "https://api.country.is/"
            ])
            let evidence = CountryEvidence.decode(provider: "country.is", status: 200, data: Data(response.utf8))
            return .systemExit(country: evidence.country, expected: expectedCountry)
        } catch FirewallFailure.process(exitCode: 28, message: _) {
            return NetworkCheck(title: title, result: "Истекло время системного запроса", outcome: .timedOut)
        } catch {
            return NetworkCheck(title: title, result: "Системный запрос не прошёл", outcome: .unavailable)
        }
    }

    private static func checkDirect(_ probe: (family: String, host: String, label: String)) -> NetworkCheck {
        let v6 = probe.family == "inet6"
        let title = v6 ? "Прямой IPv6" : "Прямой IPv4"
        guard let routes = try? RootCommand.run("/usr/sbin/netstat", ["-rn", "-f", probe.family]) else {
            return NetworkCheck(title: title, result: "Не удалось прочитать маршруты", outcome: .unavailable)
        }
        let interfaces = Set(routes.split(whereSeparator: \.isNewline).compactMap { line -> String? in
            let fields = line.split(whereSeparator: \.isWhitespace)
            guard fields.count >= 4, fields[0] == "default" else { return nil }
            let name = String(fields[3])
            guard !name.hasPrefix("utun"), name != "lo0", if_nametoindex(name) != 0 else { return nil }
            if v6 && !hasGlobalIPv6(name) { return nil }
            return name
        })
        guard !interfaces.isEmpty else {
            return NetworkCheck(title: title, result: "Не проверено · нет подходящего маршрута", outcome: .notApplicable)
        }
        var blocked = 0
        for interface in interfaces.sorted() {
            guard let before = packets(probe.label) else { continue }
            do {
                _ = try RootCommand.run("/usr/bin/nc", [v6 ? "-6" : "-4", "-n", "-z", "-G", "1",
                                                        "-b", interface, probe.host, "443"])
                return NetworkCheck(title: title, result: "Прямое соединение прошло через \(interface)", outcome: .violation)
            } catch {
                if let after = packets(probe.label), after > before { blocked += 1 }
            }
        }
        let result = blocked == interfaces.count ? "Заблокирован PF" : "Не удалось подтвердить блокировку PF"
        return NetworkCheck(title: title, result: result, outcome: blocked == interfaces.count ? .confirmed : .inconclusive)
    }

    private static func packets(_ label: String) -> UInt64? {
        guard let output = try? RootCommand.run("/sbin/pfctl", ["-a", FirewallRules.anchor, "-s", "labels"]) else { return nil }
        for line in output.split(whereSeparator: \.isNewline) {
            let fields = line.split(whereSeparator: \.isWhitespace)
            if fields.count >= 3, fields[0] == label { return UInt64(fields[2]) }
        }
        return nil
    }

    private static func hasGlobalIPv6(_ interface: String) -> Bool {
        guard let text = try? RootCommand.run("/sbin/ifconfig", [interface]) else { return false }
        return text.split(whereSeparator: \.isNewline).contains { line in
            let fields = line.split(whereSeparator: \.isWhitespace)
            guard fields.count > 1, fields[0] == "inet6" else { return false }
            return fields[1].first == "2" || fields[1].first == "3"
        }
    }

    private static func checkDNS(tunnel: String) -> NetworkCheck {
        let title = "Системный DNS"
        // Filter by interface in PKTAP itself. The presentation of interface
        // metadata in tcpdump's text differs between macOS releases.
        let name = "cg-" + UUID().uuidString.lowercased() + ".example.com"
        let inside = dnsCapture(filter: "if=\(tunnel) and dir=out")
        let outside = dnsCapture(filter: "if != \(tunnel) and if != lo0 and dir=out")
        let captures = [inside, outside]
        let stop = DispatchWorkItem {
            for (process, _) in captures where process.isRunning { kill(process.processIdentifier, SIGINT) }
        }
        DispatchQueue.global().asyncAfter(deadline: .now() + 4, execute: stop)
        Thread.sleep(forTimeInterval: 0.4)
        guard captures.allSatisfy({ $0.0.isRunning }) else {
            for (process, _) in captures where process.isRunning { process.terminate() }
            stop.cancel()
            return NetworkCheck(title: title, result: "Не проверено · захват DNS недоступен", outcome: .unavailable)
        }
        let lookup = Process()
        lookup.executableURL = URL(fileURLWithPath: "/usr/bin/dscacheutil")
        lookup.arguments = ["-q", "host", "-a", "name", name]
        lookup.standardOutput = FileHandle.nullDevice
        lookup.standardError = FileHandle.nullDevice
        try? lookup.run()
        let observations = captures.map { process, pipe in
            let data = pipe.fileHandleForReading.readDataToEndOfFile()
            process.waitUntilExit()
            return String(decoding: data, as: UTF8.self).contains(name)
        }
        stop.cancel()
        if lookup.isRunning { lookup.terminate() }
        if observations[1] {
            // A capture on the outbound path does not prove delivery after PF.
            return NetworkCheck(title: title, result: "DNS замечен вне туннеля · доставка не подтверждена", outcome: .inconclusive)
        }
        if observations[0] {
            return NetworkCheck(title: title, result: "Запрос замечен только в туннеле HAPP", outcome: .confirmed)
        }
        return NetworkCheck(title: title, result: "Не проверено · открытый DNS-запрос не виден", outcome: .inconclusive)
    }

    private static func dnsCapture(filter: String) -> (Process, Pipe) {
        let process = Process()
        let output = Pipe()
        process.executableURL = URL(fileURLWithPath: "/usr/sbin/tcpdump")
        process.arguments = ["-n", "-l", "-i", "pktap,all", "-Q", filter,
                             "-s", "512", "-c", "32", "udp dst port 53 or tcp dst port 53"]
        process.standardOutput = output
        process.standardError = FileHandle.nullDevice
        try? process.run()
        return (process, output)
    }
}
