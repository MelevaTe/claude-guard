import Foundation
import AppKit

@MainActor
enum HelperInstaller {
    static var exists: Bool { FileManager.default.fileExists(atPath: FirewallConstants.helperPath) }
    static func install() throws {
        let app = Bundle.main.bundleURL
        guard app.path == "/Applications/Claude Guard.app" else {
            throw GuardError.unavailable("Сначала переместите Claude Guard в «Программы»")
        }
        let helper = app.appendingPathComponent("Contents/Library/LaunchServices/ClaudeGuardHelper")
        try authorize(command: shellQuote(helper.path) + " --install " + shellQuote(app.path) + " " + String(getuid()))
    }
    static func uninstall() throws {
        let helper = Bundle.main.bundleURL.appendingPathComponent("Contents/Library/LaunchServices/ClaudeGuardHelper")
        try authorize(command: shellQuote(helper.path) + " --uninstall")
    }
    private static func shellQuote(_ value: String) -> String { "'" + value.replacingOccurrences(of: "'", with: "'\\''") + "'" }
    private static func authorize(command: String) throws {
        let literal = command.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"")
        guard let script = NSAppleScript(source: "do shell script \"\(literal)\" with administrator privileges") else {
            throw GuardError.unavailable("Не удалось запросить права администратора")
        }
        NSApplication.shared.activate(ignoringOtherApps: true)
        var error: NSDictionary?
        script.executeAndReturnError(&error)
        if let error {
            if error[NSAppleScript.errorNumber] as? Int == -128 { throw GuardError.unavailable("Установка отменена") }
            throw GuardError.unavailable(error[NSAppleScript.errorMessage] as? String ?? "Установка не завершена")
        }
    }
}
