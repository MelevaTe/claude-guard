import Foundation
import Security
import Darwin

enum RootInstaller {
    static func install(appURL: URL, uid: UInt32) throws {
        guard geteuid() == 0, uid >= 501, let user = getpwuid(uid),
              appURL.path == "/Applications/Claude Guard.app" else {
            throw FirewallFailure.command("Установка требует прав администратора")
        }
        let username = String(cString: user.pointee.pw_name)
        let home = String(cString: user.pointee.pw_dir)
        try RootDisk.withInstallation {
            try prepareDirectory()
            try replace(appURL: appURL, uid: uid, username: username, home: home)
        }
    }

    private static func prepareDirectory() throws {
        if try fileInfo(at: RootDisk.directory) == nil {
            try FileManager.default.createDirectory(at: RootDisk.directory, withIntermediateDirectories: false,
                attributes: [.posixPermissions: 0o700, .ownerAccountID: 0, .groupOwnerAccountID: 0])
        }
        guard let info = try fileInfo(at: RootDisk.directory),
              info.st_mode & S_IFMT == S_IFDIR, info.st_uid == 0, info.st_mode & 0o077 == 0 else {
            throw FirewallFailure.command("Каталог службы должен принадлежать root и быть закрыт для других пользователей")
        }
    }

    private static func replace(appURL: URL, uid: UInt32, username: String, home: String) throws {
        let registration = RootDisk.installationURL
        let helper = URL(fileURLWithPath: FirewallConstants.helperPath)
        let launchPlist = URL(fileURLWithPath: FirewallConstants.launchPlist)
        let files = [registration, helper, launchPlist]
        let previous = try files.map { try FileSnapshot(at: $0) }
        let wasRegistered = try isRegistered()
        if wasRegistered && previous.contains(where: { $0 == nil }) {
            throw FirewallFailure.command("У работающей службы неполный комплект файлов. Обновление остановлено до проверки")
        }

        let oldInstallation = try previous[0].map { try JSONDecoder().decode(HelperInstallation.self, from: $0.data) }
        if let oldInstallation, oldInstallation.uid != uid {
            throw FirewallFailure.command("Служба уже установлена другим пользователем Mac")
        }
        let signing = try installerSigningInfo()
        let clientRequirement = signing.requirement(for: GuardConstants.appID)
        let appCode = try validatedCode(at: appURL, requirement: clientRequirement)
        if let oldInstallation {
            try validate(appCode, requirement: oldInstallation.clientRequirement)
        }

        let helperRequirement = signing.requirement(for: FirewallConstants.service)
        let oldRevision: Int?
        if previous[1] != nil {
            let code = try validatedCode(at: helper, requirement: helperRequirement)
            oldRevision = try revision(of: code)
        } else {
            oldRevision = nil
        }

        // Copy the bytes to a root-only directory before validating what will be installed.
        let staged = RootDisk.directory.appendingPathComponent("install-" + UUID().uuidString)
        let binary = try Data(contentsOf: appURL.appendingPathComponent("Contents/Library/LaunchServices/ClaudeGuardHelper"))
        try RootDisk.write(binary, to: staged, mode: 0o755)
        defer { try? FileManager.default.removeItem(at: staged) }
        let stagedInfo = try signingInfo(for: validatedCode(at: staged, requirement: helperRequirement))
        guard stagedInfo[kSecCodeInfoUnique as String] as? Data == signing.hash else {
            throw FirewallFailure.command("Встроенная служба отличается от запущенного установщика")
        }
        let installation = HelperInstallation(uid: uid, username: username, home: home, clientRequirement: clientRequirement)
        let installationData = try JSONEncoder().encode(installation)
        let plist: [String: Any] = [
            "Label": FirewallConstants.service,
            "ProgramArguments": [FirewallConstants.helperPath],
            "MachServices": [FirewallConstants.service: true],
            "RunAtLoad": true, "KeepAlive": true, "ThrottleInterval": 2,
            "AbandonProcessGroup": true,
            "AssociatedBundleIdentifiers": [GuardConstants.appID],
            "StandardOutPath": FirewallConstants.dataPath + "/helper.log",
            "StandardErrorPath": FirewallConstants.dataPath + "/helper.log"
        ]
        let data = try PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0)
        try HelperInstallTransaction.replace(wasRegistered: wasRegistered, stop: stopService, start: startService, write: {
            try RootDisk.write(installationData, to: registration)
            try RootDisk.write(binary, to: helper, mode: 0o755)
            try RootDisk.write(data, to: launchPlist, mode: 0o644)
        }, restore: {
            zip(files, previous).compactMap { url, snapshot in
                do {
                    if let snapshot {
                        try RootDisk.write(snapshot.data, to: url, mode: snapshot.mode)
                    } else if try fileInfo(at: url) != nil {
                        try FileManager.default.removeItem(at: url)
                    }
                    return nil
                } catch {
                    return url.lastPathComponent + " — " + error.localizedDescription
                }
            }
        }, verifyNew: {
            try verifyService(revision: FirewallConstants.helperRevision, requireHealthy: true)
        }, verifyPrevious: {
            if let oldRevision { try verifyService(revision: oldRevision, requireHealthy: false) }
        })
    }

    private struct FileSnapshot {
        let data: Data
        let mode: Int

        init?(at url: URL) throws {
            guard let info = try fileInfo(at: url) else { return nil }
            guard info.st_mode & S_IFMT == S_IFREG, info.st_uid == 0, info.st_mode & 0o022 == 0 else {
                throw FirewallFailure.command("Проверьте владельца и права файла " + url.lastPathComponent)
            }
            data = try Data(contentsOf: url)
            mode = Int(info.st_mode & 0o777)
        }
    }

    private static func fileInfo(at url: URL) throws -> stat? {
        var info = stat()
        if lstat(url.path, &info) == 0 { return info }
        if errno == ENOENT { return nil }
        throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO)
    }

    private struct InstallerSigning {
        let team: String
        let hash: Data

        func requirement(for identifier: String) -> String {
            "anchor apple generic and identifier \"\(identifier)\" and certificate leaf[subject.OU] = \"\(team)\""
        }
    }

    private static func installerSigningInfo() throws -> InstallerSigning {
        var running: SecCode?
        var code: SecStaticCode?
        guard SecCodeCopySelf([], &running) == errSecSuccess, let running,
              SecCodeCopyStaticCode(running, [], &code) == errSecSuccess, let code else {
            throw FirewallFailure.command("Не удалось прочитать подпись установщика")
        }
        let info = try signingInfo(for: code)
        guard let team = info[kSecCodeInfoTeamIdentifier as String] as? String,
              team.range(of: "^[A-Z0-9]{10}$", options: .regularExpression) != nil,
              let hash = info[kSecCodeInfoUnique as String] as? Data else {
            throw FirewallFailure.command("Для установки нужна подпись службы с Apple Team ID")
        }
        let signing = InstallerSigning(team: team, hash: hash)
        try validate(code, requirement: signing.requirement(for: FirewallConstants.service))
        return signing
    }

    private static func validatedCode(at url: URL, requirement: String) throws -> SecStaticCode {
        var code: SecStaticCode?
        guard SecStaticCodeCreateWithPath(url as CFURL, [], &code) == errSecSuccess, let code else {
            throw FirewallFailure.command("Не удалось прочитать подпись " + url.lastPathComponent)
        }
        try validate(code, requirement: requirement)
        return code
    }

    private static func validate(_ code: SecStaticCode, requirement: String) throws {
        var policy: SecRequirement?
        let flags = SecCSFlags(rawValue: kSecCSCheckAllArchitectures | kSecCSStrictValidate)
        guard SecRequirementCreateWithString(requirement as CFString, [], &policy) == errSecSuccess, let policy,
              SecStaticCodeCheckValidity(code, flags, policy) == errSecSuccess else {
            throw FirewallFailure.command("Подпись приложения или службы не соответствует требованиям установки")
        }
    }

    private static func signingInfo(for code: SecStaticCode) throws -> [String: Any] {
        var info: CFDictionary?
        guard SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess,
              let fields = info as? [String: Any] else {
            throw FirewallFailure.command("Не удалось прочитать сведения о подписи службы")
        }
        return fields
    }

    private static func revision(of code: SecStaticCode) throws -> Int {
        let fields = try signingInfo(for: code)
        guard let info = fields[kSecCodeInfoPList as String] as? [String: Any],
              let version = info["CFBundleVersion"] as? String, let revision = Int(version) else {
            throw FirewallFailure.command("Не удалось прочитать ревизию установленной службы")
        }
        return revision
    }

    private static let serviceTarget = "system/" + FirewallConstants.service

    private static func isRegistered() throws -> Bool {
        do {
            _ = try RootCommand.run("/bin/launchctl", ["print", serviceTarget])
            return true
        } catch FirewallFailure.process(exitCode: 113, message: _) { // launchctl: service not found
            return false
        }
    }

    private static func stopService() throws {
        if try isRegistered() {
            _ = try RootCommand.run("/bin/launchctl", ["bootout", serviceTarget])
        }
    }

    private static func startService() throws {
        _ = try RootCommand.run("/bin/launchctl", ["bootstrap", "system", FirewallConstants.launchPlist])
    }

    private static func verifyService(revision: Int, requireHealthy: Bool) throws {
        let connection = NSXPCConnection(machServiceName: FirewallConstants.service, options: .privileged)
        connection.remoteObjectInterface = NSXPCInterface(with: FirewallControl.self)
        connection.resume()
        defer { connection.invalidate() }
        let ready = DispatchSemaphore(value: 0)
        let proxy = connection.remoteObjectProxyWithErrorHandler { _ in } as? FirewallControl
        proxy?.status { data in
            guard let status = try? JSONDecoder().decode(FirewallStatus.self, from: data),
                  status.helperRevision == revision, !requireHealthy || status.mode != .error else { return }
            ready.signal()
        }
        guard ready.wait(timeout: .now() + 8) == .success else {
            throw FirewallFailure.command("Служба ревизии \(revision) не подтвердила готовность через XPC")
        }
    }

    static func ensureHappConnected(_ installation: HelperInstallation) {
        if (try? HappMonitor.capturePin(home: URL(fileURLWithPath: installation.home), permitNoConnections: true)) != nil { return }
        connectHapp(installation)
    }

    @discardableResult
    static func connectHapp(_ installation: HelperInstallation) -> Bool {
        (try? RootCommand.run("/bin/launchctl", ["asuser", String(installation.uid), "/usr/bin/sudo", "-u", installation.username,
            "/usr/bin/open", "-g", "-b", "com.happ.www", "happ://connect"])) != nil
    }

    static func uninstall() throws {
        try RootDisk.withInstallation {
            try RootDisk.withPFOperation {
                var state = (try? RootDisk.load(PersistentFirewall.self, from: RootDisk.stateURL)) ?? PersistentFirewall()
                if state.enabled || ((try? String(contentsOfFile: "/etc/pf.conf", encoding: .utf8))?.contains(FirewallRules.begin) == true) {
                    try PFController().disable(state: &state)
                }
                try stopService()
                for path in [FirewallConstants.launchPlist, FirewallConstants.helperPath, FirewallConstants.dataPath,
                             "/etc/pf.anchors/" + FirewallRules.anchor] {
                    if FileManager.default.fileExists(atPath: path) { try FileManager.default.removeItem(atPath: path) }
                }
            }
        }
    }
}

enum HelperInstallTransaction {
    static func replace(wasRegistered: Bool, stop: () throws -> Void, start: () throws -> Void,
                        write: () throws -> Void, restore: () -> [String],
                        verifyNew: () throws -> Void, verifyPrevious: () throws -> Void) throws {
        if wasRegistered { try stop() }
        var started = false
        do {
            try write()
            started = true // bootstrap can register the job before returning an error.
            try start()
            try verifyNew()
        } catch {
            let installationFailure = error.localizedDescription
            do {
                if started { try stop() }
                let failures = restore()
                guard failures.isEmpty else { throw FirewallFailure.command(failures.joined(separator: "; ")) }
                if wasRegistered {
                    try start()
                    try verifyPrevious()
                }
            } catch {
                throw FirewallFailure.command("Обновление службы не завершено. \(installationFailure). Не удалось завершить восстановление: \(error.localizedDescription)")
            }
            let recovery = wasRegistered ? "Прежняя служба восстановлена и отвечает" : "Файлы возвращены в состояние до установки"
            throw FirewallFailure.command("Установка службы не завершена. \(installationFailure). \(recovery)")
        }
    }
}
