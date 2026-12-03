import Foundation
import OSLog
import UserNotifications

@MainActor
final class GuardNotifications {
    private static let preferenceKey = "protectionNotificationsEnabled"
    private static let identifier = "protection.attention"
    private static let identifiers = [identifier, "protection.blocked", "protection.unverified", "protection.restored"]
    private let center = UNUserNotificationCenter.current()
    private let log = Logger(subsystem: "com.melevate.ClaudeGuard", category: "notifications")

    var enabled: Bool {
        get { UserDefaults.standard.bool(forKey: Self.preferenceKey) }
        set { UserDefaults.standard.set(newValue, forKey: Self.preferenceKey) }
    }

    func requestPermission() async throws -> Bool {
        switch await center.notificationSettings().authorizationStatus {
        case .notDetermined:
            return try await center.requestAuthorization(options: [.alert])
        case .authorized, .provisional, .ephemeral:
            return true
        case .denied:
            return false
        @unknown default:
            return false
        }
    }

    func sendAttention(_ reason: String) {
        let content = UNMutableNotificationContent()
        content.title = "Claude Guard · Нужно внимание"
        content.body = reason
        center.add(UNNotificationRequest(identifier: Self.identifier, content: content, trigger: nil)) { [log] error in
            if let error { log.error("Notification scheduling failed: \(error.localizedDescription, privacy: .private)") }
        }
    }

    func clear() {
        center.removePendingNotificationRequests(withIdentifiers: Self.identifiers)
        center.removeDeliveredNotifications(withIdentifiers: Self.identifiers)
    }
}
