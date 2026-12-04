import Foundation

#if PROBE_DAEMON
import OSLog

let revision = Int(ProcessInfo.processInfo.environment["PROBE_REVISION"] ?? "") ?? 0
Logger(subsystem: "com.melevate.ClaudeGuard.RegistrationProbe", category: "daemon")
    .notice("Started probe revision \(revision), uid \(getuid())")
#else
import ServiceManagement

let service = SMAppService.daemon(plistName: "com.melevate.ClaudeGuard.RegistrationProbe.Daemon.plist")
func printStatus() {
    switch service.status {
    case .notRegistered: print("notRegistered")
    case .enabled: print("enabled")
    case .requiresApproval: print("requiresApproval")
    case .notFound: print("notFound")
    @unknown default: print("unknown")
    }
}

do {
    switch CommandLine.arguments.dropFirst().first ?? "status" {
    case "status": break
    case "register": try service.register()
    case "unregister": try service.unregister()
    case "settings": SMAppService.openSystemSettingsLoginItems()
    default:
        fputs("Usage: SMAppServiceProbe [status|register|unregister|settings]\n", stderr)
        exit(64)
    }
    printStatus()
} catch {
    let failure = error as NSError
    fputs("\(failure.domain) \(failure.code): \(failure.localizedDescription)\n", stderr)
    printStatus()
    exit(1)
}
#endif
