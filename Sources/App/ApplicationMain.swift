import AppKit
import SwiftUI
import Combine
import UserNotifications

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate, NSPopoverDelegate, NSWindowDelegate, UNUserNotificationCenterDelegate {
    private var item: NSStatusItem?
    private let popover = NSPopover()
    private var previewWindow: NSWindow?
    private var dialogWindows: [String: NSWindow] = [:]
    private var escapeDismissibleWindows: Set<NSWindow> = []
    private var lastPanelFrame: NSRect?
    private let controller = GuardController()
    private var subscription: AnyCancellable?
    private var badge: GuardArtwork.Badge = .checking
    private var localPanelMonitor: Any?
    private var globalPanelMonitor: Any?
    private var closingPanel = false
    private var reopenAfterClose = false

    private var usesPopover: Bool {
        #if DEBUG
        return !controller.preview || CommandLine.arguments.contains("--preview-popover")
        #else
        return !controller.preview
        #endif
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.accessory)
        installEditShortcuts()
        UNUserNotificationCenter.current().delegate = self
        if usesPopover {
            item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
            item?.button?.image = GuardArtwork.menuIcon(badge)
            item?.button?.target = self
            item?.button?.action = #selector(togglePanel)
        }
        controller.presentDialog = { [weak self] dialog in self?.showDialog(dialog) }
        let hosting = NSHostingController(rootView: GuardView(controller: controller, showDialog: { [weak self] dialog in
            self?.showDialog(dialog)
        }))
        if !usesPopover {
            let window = NSWindow(contentViewController: hosting)
            window.title = "Claude Guard · Предпросмотр"
            window.styleMask = [.titled, .closable]
            window.isReleasedWhenClosed = false
            window.setContentSize(hosting.view.fittingSize)
            window.center()
            previewWindow = window
        } else {
            // Own dismissal so AppKit and the status button cannot toggle the same click.
            popover.behavior = .applicationDefined
            popover.delegate = self
            popover.contentViewController = hosting
            popover.contentSize = hosting.view.fittingSize
            installPanelMonitors()
        }
        subscription = controller.objectWillChange.debounce(for: .milliseconds(25), scheduler: RunLoop.main).sink { [weak self, weak hosting] _ in
            DispatchQueue.main.async { [weak self, weak hosting] in
                guard let self else { return }
                if let hosting {
                    let size = hosting.view.fittingSize
                    if let window = self.previewWindow {
                        if size != window.contentLayoutRect.size { window.setContentSize(size) }
                    } else if size != self.popover.contentSize {
                        self.popover.contentSize = size
                    }
                }
                self.updateMenuBarDescription()
            }
        }
        updateMenuBarDescription()
        DispatchQueue.main.async { [weak self] in self?.showPanel() }
    }
    private func installEditShortcuts() {
        let menu = NSMenu()
        let edit = NSMenuItem()
        edit.submenu = NSMenu(title: "Правка")
        edit.submenu?.addItem(withTitle: "Вырезать", action: #selector(NSText.cut(_:)), keyEquivalent: "x")
        edit.submenu?.addItem(withTitle: "Копировать", action: #selector(NSText.copy(_:)), keyEquivalent: "c")
        edit.submenu?.addItem(withTitle: "Вставить", action: #selector(NSText.paste(_:)), keyEquivalent: "v")
        edit.submenu?.addItem(withTitle: "Выделить всё", action: #selector(NSText.selectAll(_:)), keyEquivalent: "a")
        menu.addItem(edit)
        let window = NSMenuItem()
        window.submenu = NSMenu(title: "Окно")
        window.submenu?.addItem(withTitle: "Закрыть окно", action: #selector(NSWindow.performClose(_:)), keyEquivalent: "w")
        menu.addItem(window)
        NSApp.mainMenu = menu
    }

    nonisolated func userNotificationCenter(_ center: UNUserNotificationCenter, willPresent notification: UNNotification) async -> UNNotificationPresentationOptions {
        [.banner, .list]
    }
    nonisolated func userNotificationCenter(_ center: UNUserNotificationCenter, didReceive response: UNNotificationResponse) async {
        if response.actionIdentifier == UNNotificationDefaultActionIdentifier {
            await showPanel()
        }
    }
    private func updateMenuBarDescription() {
        let next: GuardArtwork.Badge
        if controller.requiresAttention {
            next = .attention
        } else {
            switch controller.state {
            case .setup: next = .off
            case .loading, .checking, .blocked: next = .checking
            case .allowed: next = .protected
            case .error: next = .attention
            }
        }
        if badge != next {
            badge = next
            item?.button?.image = GuardArtwork.menuIcon(next)
        }
        let label = "Claude Guard · " + controller.title
        let status = controller.statusText
        item?.button?.toolTip = status.isEmpty ? label : [label, status].joined(separator: "\n")
        item?.button?.setAccessibilityLabel(label)
        item?.button?.setAccessibilityHelp(status.isEmpty ? nil : status)
    }
    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        showPanel()
        return true
    }
    private func showPanel() {
        if closingPanel {
            reopenAfterClose = true
            return
        }
        if let previewWindow {
            NSApp.activate(ignoringOtherApps: true)
            previewWindow.makeKeyAndOrderFront(nil)
        } else if let button = item?.button, button.window != nil {
            controller.prepareForDisplay()
            popover.animates = !NSWorkspace.shared.accessibilityDisplayShouldReduceMotion
            popover.show(relativeTo: button.bounds, of: button,
                         preferredEdge: button.isFlipped ? .maxY : .minY)
            // Apply the key-window appearance as the animation starts.
            if let window = popover.contentViewController?.view.window {
                window.title = "Claude Guard"
                window.makeKey()
                lastPanelFrame = window.frame
            }
        }
    }

    private func installPanelMonitors() {
        localPanelMonitor = NSEvent.addLocalMonitorForEvents(matching: [.leftMouseDown, .rightMouseDown, .keyDown]) { [weak self] event in
            guard let self, let window = event.window else { return event }
            if event.type == .keyDown, event.keyCode == 53, self.escapeDismissibleWindows.contains(window) {
                window.close()
                return nil
            }
            guard self.popover.isShown else { return event }
            let panel = self.popover.contentViewController?.view.window
            if event.type == .keyDown {
                let closeShortcut = event.modifierFlags.intersection(.deviceIndependentFlagsMask) == .command
                    && event.charactersIgnoringModifiers == "w"
                if window === panel, event.keyCode == 53 || closeShortcut {
                    self.popover.close()
                    return nil
                }
            } else if self.dialogWindows.isEmpty, window !== panel, window !== self.item?.button?.window {
                self.popover.close()
            }
            return event
        }
        globalPanelMonitor = NSEvent.addGlobalMonitorForEvents(matching: [.leftMouseDown, .rightMouseDown]) { [weak self] _ in
            Task { @MainActor in
                guard let self, self.dialogWindows.isEmpty, self.popover.isShown else { return }
                self.popover.close()
            }
        }
    }

    func applicationWillTerminate(_ notification: Notification) {
        if let localPanelMonitor { NSEvent.removeMonitor(localPanelMonitor) }
        if let globalPanelMonitor { NSEvent.removeMonitor(globalPanelMonitor) }
    }

    func popoverWillClose(_ notification: Notification) {
        closingPanel = true
    }

    func popoverDidClose(_ notification: Notification) {
        closingPanel = false
        if reopenAfterClose {
            reopenAfterClose = false
            showPanel()
        }
    }

    @objc private func togglePanel() {
        if closingPanel {
            reopenAfterClose.toggle()
        } else if popover.isShown {
            popover.close()
        } else {
            showPanel()
        }
    }

    private func showDialog(_ dialog: GuardDialog) {
        let title = dialog.title
        if let existing = dialogWindows[title] {
            switch dialog {
            case .network, .trialSummary:
                let content = makeDialogContent(dialog, window: existing)
                existing.contentViewController = content
                existing.setContentSize(content.view.fittingSize)
            default:
                break
            }
            NSApp.activate(ignoringOtherApps: true)
            existing.makeKeyAndOrderFront(nil)
            return
        }

        let window = NSWindow(contentRect: .zero, styleMask: [.titled, .closable], backing: .buffered, defer: false)
        window.title = title
        window.isReleasedWhenClosed = false
        window.delegate = self
        let content = makeDialogContent(dialog, window: window)
        window.contentViewController = content
        window.setContentSize(content.view.fittingSize)
        positionDialog(window)
        dialogWindows[title] = window
        if dialog.dismissesOnEscape { escapeDismissibleWindows.insert(window) }
        NSApp.activate(ignoringOtherApps: true)
        window.makeKeyAndOrderFront(nil)
    }

    private func makeDialogContent(_ dialog: GuardDialog, window: NSWindow) -> NSViewController {
        NSHostingController(rootView: dialog.content(controller: controller, close: { [weak window] in
            window?.close()
        }))
    }

    private func positionDialog(_ window: NSWindow) {
        let panel = previewWindow ?? popover.contentViewController?.view.window
        if let panel, panel.isVisible { lastPanelFrame = panel.frame }
        guard let anchor = lastPanelFrame,
              let screen = NSScreen.screens.first(where: { $0.frame.contains(NSPoint(x: anchor.midX, y: anchor.midY)) })
        else {
            window.center()
            return
        }

        let visible = screen.visibleFrame.insetBy(dx: 8, dy: 8)
        let size = window.frame.size
        let gap: CGFloat = 10
        let right = anchor.maxX + gap
        let left = anchor.minX - gap - size.width
        let top = min(anchor.maxY, visible.maxY)
        let y = max(visible.minY, top - size.height)
        let candidates = [right, left].filter { $0 >= visible.minX && $0 + size.width <= visible.maxX }
        let openFrames = dialogWindows.values.map(\.frame)
        let x = candidates.first { x in
            let frame = NSRect(origin: NSPoint(x: x, y: y), size: size)
            return !openFrames.contains { $0.intersects(frame) }
        } ?? candidates.first

        if let x {
            window.setFrameOrigin(NSPoint(x: x, y: y))
        } else {
            // On a narrow display, use the space beneath the panel if available.
            let x = min(max(anchor.midX - size.width / 2, visible.minX), max(visible.minX, visible.maxX - size.width))
            window.setFrameOrigin(NSPoint(x: x, y: max(visible.minY, anchor.minY - gap - size.height)))
        }
    }

    func windowWillClose(_ notification: Notification) {
        guard let window = notification.object as? NSWindow, dialogWindows[window.title] === window else { return }
        escapeDismissibleWindows.remove(window)
        dialogWindows.removeValue(forKey: window.title)
        guard window.isKeyWindow else { return }
        DispatchQueue.main.async { [weak self] in
            guard let self, NSApp.isActive, NSApp.keyWindow == nil else { return }
            if let dialog = NSApp.orderedWindows.first(where: { self.dialogWindows[$0.title] === $0 }) {
                dialog.makeKeyAndOrderFront(nil)
            } else if let previewWindow = self.previewWindow, previewWindow.isVisible {
                previewWindow.makeKey()
            } else if self.popover.isShown {
                self.popover.contentViewController?.view.window?.makeKey()
            }
        }
    }
}

@main
struct GuardApplication {
    @MainActor
    static func main() {
        do {
            let arguments = CommandLine.arguments.dropFirst()
            if let option = arguments.first {
                if option == "--install-helper" {
                    try HelperInstaller.install()
                    print("Helper installed")
                    exit(0)
                }
                if let request = try FirewallRequest(cliOption: option, argument: arguments.dropFirst().first) {
                    Task { @MainActor in
                        do {
                            let value = try await FirewallClient().call(request)
                            print(String(decoding: try JSONEncoder().encode(value), as: UTF8.self))
                            exit(value.mode == .error ? 1 : 0)
                        } catch { exitWithError(error) }
                    }
                    dispatchMain()
                }
            }
        } catch { exitWithError(error) }
        let application = NSApplication.shared
        let delegate = AppDelegate()
        application.delegate = delegate
        withExtendedLifetime(delegate) { application.run() }
    }

    private static func exitWithError(_ error: Error) -> Never {
        fputs(error.localizedDescription + "\n", stderr)
        exit(1)
    }
}
