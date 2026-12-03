import Foundation
import Security
import Darwin

enum RootInstaller {
    static func install(appURL: URL, uid: UInt32) throws {
        guard geteuid() == 0, uid >= 501, let user = getpwuid(uid),
              appURL.path == "/Applications/Claude Guard.app" else {
            throw FirewallFailure.command("Установка требует прав администратора")
        }
        var code: SecStaticCode?
        guard SecStaticCodeCreateWithPath(appURL as CFURL, [], &code) == errSecSuccess, let code,
              SecStaticCodeCheckValidity(code, SecCSFlags(rawValue: kSecCSCheckAllArchitectures | kSecCSStrictValidate), nil) == errSecSuccess else {
            throw FirewallFailure.command("Подпись приложения повреждена")
        }
        var requirement: SecRequirement?
        var requirementText: CFString?
        guard SecCodeCopyDesignatedRequirement(code, [], &requirement) == errSecSuccess, let requirement,
              SecRequirementCopyString(requirement, [], &requirementText) == errSecSuccess,
              let requirementText else { throw FirewallFailure.command("Не удалось проверить приложение") }
        let username = String(cString: user.pointee.pw_name)
        let home = String(cString: user.pointee.pw_dir)
        let installation = HelperInstallation(uid: uid, username: username, home: home, clientRequirement: requirementText as String)
        var directoryInfo = stat()
        if lstat(RootDisk.directory.path, &directoryInfo) == 0 {
            guard directoryInfo.st_mode & S_IFMT == S_IFDIR, directoryInfo.st_uid == 0 else {
                throw FirewallFailure.command("Каталог службы принадлежит другому пользователю")
            }
        }
        try FileManager.default.createDirectory(at: RootDisk.directory, withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700, .ownerAccountID: 0, .groupOwnerAccountID: 0])
        try FileManager.default.setAttributes([.posixPermissions: 0o700, .ownerAccountID: 0, .groupOwnerAccountID: 0], ofItemAtPath: RootDisk.directory.path)
        if let old = try? RootDisk.load(HelperInstallation.self, from: RootDisk.installationURL), old.uid != uid {
            throw FirewallFailure.command("Служба уже установлена другим пользователем Mac")
        }
        try RootDisk.save(installation, to: RootDisk.installationURL)
        let source = appURL.appendingPathComponent("Contents/Library/LaunchServices/ClaudeGuardHelper")
        let binary = try Data(contentsOf: source)
        try RootDisk.write(binary, to: URL(fileURLWithPath: FirewallConstants.helperPath), mode: 0o755)
        try FileManager.default.setAttributes([.ownerAccountID: 0, .groupOwnerAccountID: 0], ofItemAtPath: FirewallConstants.helperPath)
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
        try RootDisk.write(data, to: URL(fileURLWithPath: FirewallConstants.launchPlist), mode: 0o644)
        _ = try RootCommand.run("/bin/launchctl", ["bootout", "system/" + FirewallConstants.service], acceptFailure: true)
        _ = try RootCommand.run("/bin/launchctl", ["bootstrap", "system", FirewallConstants.launchPlist])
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
        try RootDisk.withPFOperation {
            var state = (try? RootDisk.load(PersistentFirewall.self, from: RootDisk.stateURL)) ?? PersistentFirewall()
            if state.enabled || ((try? String(contentsOfFile: "/etc/pf.conf", encoding: .utf8))?.contains(FirewallRules.begin) == true) {
                try PFController().disable(state: &state)
            }
            _ = try RootCommand.run("/bin/launchctl", ["bootout", "system/" + FirewallConstants.service], acceptFailure: true)
            for path in [FirewallConstants.launchPlist, FirewallConstants.helperPath, FirewallConstants.dataPath,
                         "/etc/pf.anchors/" + FirewallRules.anchor] {
                if FileManager.default.fileExists(atPath: path) { try FileManager.default.removeItem(atPath: path) }
            }
        }
    }
}
