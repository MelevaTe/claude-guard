import Foundation
import AppKit
import ServiceManagement

@MainActor
final class GuardController: ObservableObject {
    enum State: Equatable { case loading, setup, checking, blocked, allowed, error }
    @Published private(set) var state: State = .loading
    @Published private(set) var detail = ""
    @Published private(set) var activity: FirewallActivity?
    @Published private(set) var recoveryIssue: FirewallRecoveryIssue?
    @Published private(set) var trialDeadline: Date?
    @Published private(set) var busy = false
    @Published private(set) var lastCheck: Date?
    @Published private(set) var selectedCountry = CountryCatalog.defaultCode
    @Published private(set) var recentIncidents: [GuardIncident] = []
    @Published private(set) var lastTrial: GuardTrialSummary?
    @Published private(set) var needsServerApproval = false
    @Published private var serverApproval: HappApprovalCandidate?
    @Published private(set) var needsCountryReview = false
    @Published private(set) var helperNeedsUpdate = false
    @Published private(set) var recoveryNeedsAttention = false
    @Published private(set) var checkingNetwork = false
    @Published private(set) var notice: String?
    @Published private(set) var installed = HelperInstaller.exists
    @Published private(set) var protectionEnabled = false
    @Published private var protectionStatusUncertain = false
    @Published private(set) var notificationsEnabled = false
    @Published private(set) var changingNotifications = false
    var presentDialog: ((GuardDialog) -> Void)?
    let preview = CommandLine.arguments.contains("--preview")
    private let client = FirewallClient()
    private var polling: Task<Void, Never>?
    private lazy var notifications = GuardNotifications()
    private var alertState = ProtectionAlerts()
    private var statusRevision = UUID()
    private var noticeTask: Task<Void, Never>?
    private var startingTrial = false
    private var lastStatus: Date?
    private var confirmationExpiry: Task<Void, Never>?

    init() {
        if preview {
            state = .setup
            detail = "Предпросмотр. Защита выключена"
            #if DEBUG
            configurePreview()
            #endif
            return
        }
        if !installed {
            state = .setup
            detail = "Фоновая служба ещё не установлена."
        }
        notificationsEnabled = notifications.enabled
        if HelperInstaller.exists && SMAppService.mainApp.status == .notRegistered {
            try? SMAppService.mainApp.register()
        }
        polling = Task { [weak self] in
            while !Task.isCancelled {
                guard let self else { return }
                if HelperInstaller.exists && (!self.busy || self.startingTrial) {
                    let revision = self.statusRevision
                    do {
                        let status = try await self.client.call(.status)
                        if self.statusRevision == revision, !self.busy || status.trialDeadline != nil {
                            self.apply(status)
                        }
                    } catch {
                        if self.statusRevision == revision, !self.busy { self.reportServiceUnavailable() }
                    }
                }
                try? await Task.sleep(nanoseconds: 1_000_000_000)
            }
        }
    }
    #if DEBUG
    private func configurePreview() {
        switch CommandLine.arguments.last {
        case "checking":
            state = .checking; activity = .checkingCountry
        case "protected":
            state = .allowed; protectionEnabled = true; lastCheck = Date()
        case "waiting":
            state = .blocked; protectionEnabled = true; activity = .waitingForNetwork
        case "reconnecting":
            state = .blocked; protectionEnabled = true; activity = .reconnectingHapp
        case "verifying":
            state = .blocked; protectionEnabled = true; activity = .checkingCountry
        case "approval":
            state = .blocked; protectionEnabled = true; needsServerApproval = true
            serverApproval = HappApprovalCandidate(id: UUID(), serverChanged: true, peerCount: 2, serverName: "Пример HAPP")
        case "unavailable":
            reportServiceUnavailable()
        case "long-error":
            reportServiceUnavailable()
            detail = "Фоновая служба не ответила после повторной проверки. Claude Guard пока не может подтвердить " +
                "действующее состояние правил. Откройте меню и проверьте состояние службы. " +
                "Подробности последних попыток доступны в журнале."
        default:
            break
        }
    }
    #endif

    var title: String {
        switch state {
        case .loading: return "Проверяем состояние защиты"
        case .setup: return "Защита выключена"
        case .checking: return "Проверяем соединение"
        case .blocked: return "Интернет заблокирован"
        case .allowed: return "Mac под защитой"
        case .error: return "Защита не подтверждена"
        }
    }
    var buttonTitle: String {
        if state == .loading || protectionStatusUncertain { return "Проверяем состояние…" }
        if trialDeadline != nil { return "Завершить пробный режим" }
        if protectionEnabled { return "Выключить защиту" }
        return busy ? "Проверяем…" : "Включить защиту"
    }

    var canChangeProtection: Bool { state != .loading && !protectionStatusUncertain && !busy && !preview }

    var canSelectCountry: Bool { canChangeProtection && trialDeadline == nil }

    var hasConfirmedExit: Bool { state == .allowed && lastCheck != nil }

    var countryAccessibilityValue: String {
        let country = CountryCatalog.name(selectedCountry)
        return hasConfirmedExit ? "Выход подтверждён · \(country)" : "Выбрана страна · \(country)"
    }

    var requiresAttention: Bool {
        state != .loading && (state == .error || needsServerApproval || needsCountryReview || recoveryNeedsAttention
                             || recoveryIssue == .networkPolicyViolation)
    }

    var recoveryAdvice: String? {
        if needsServerApproval {
            if trialDeadline != nil { return "Подтверждение сервера доступно после пробного режима." }
            if helperNeedsUpdate { return "Обновите фоновую службу, чтобы подтвердить сервер." }
            if serverApproval == nil { return "Ждём сведения о выбранном сервере HAPP." }
            return serverApproval?.serverChanged == true
                ? "В HAPP выбран другой сервер. Для доступа нужно подтверждение."
                : "У сервера HAPP появились новые адреса. Для доступа нужно подтверждение."
        }
        if needsCountryReview { return "Страна выхода не совпадает. Проверьте выбранный сервер в HAPP." }
        if recoveryIssue == .networkPolicyViolation { return detail }
        if recoveryNeedsAttention, state != .error {
            switch recoveryIssue {
            case .networkUnavailable: return "Сеть долго не возвращается. Проверьте подключение."
            case .happUnavailable: return "HAPP долго не отвечает. Откройте HAPP и проверьте подключение."
            case .countryUnconfirmed: return "Страна долго не подтверждается. Проверьте сервер в HAPP."
            case .systemRequestFailed: return "Системный запрос не проходит. Запустите проверку защиты в меню."
            case .networkPolicyViolation: return detail
            case nil: return "Восстановление затянулось. Проверьте подключение HAPP."
            }
        }
        return nil
    }

    var statusText: String {
        if state == .loading {
            return detail.isEmpty ? "Запрашиваем данные фоновой службы…" : detail
        }
        if state == .error { return detail }
        if let advice = recoveryAdvice { return advice }
        switch activity {
        case .waitingForNetwork: return "Ждём сеть…"
        case .waitingForHapp: return "Ждём подключения HAPP…"
        case .reconnectingHapp: return "Запрашиваем подключение HAPP…"
        case .checkingCountry: return "Проверяем страну выхода…"
        case .retryingCountry: return "Повторяем проверку страны…"
        case nil:
            if let issue = recoveryIssue { return issue.message }
            if hasConfirmedExit { return countryAccessibilityValue }
            if state == .setup && detail == "Защита выключена" {
                return "Включите защиту перед работой с Claude."
            }
            return detail
        }
    }

    func prepareForDisplay() {
        guard installed, !busy, !preview,
              lastStatus.map({ Date().timeIntervalSince($0) > 3 }) ?? true else { return }
        state = .loading
        detail = "Запрашиваем данные фоновой службы…"
    }

    private func apply(_ status: FirewallStatus) {
        lastStatus = Date()
        if status.mode != .checking, protectionStatusUncertain { protectionStatusUncertain = false }
        let target = status.selectedCountry ?? CountryCatalog.defaultCode
        if target != selectedCountry {
            selectedCountry = target
            lastCheck = nil
        }
        if !installed { installed = true }
        if protectionEnabled != status.enabled { protectionEnabled = status.enabled }
        confirmationExpiry?.cancel()
        confirmationExpiry = nil
        let now = Date()
        let issue = status.confirmationIssue(expectedCountry: target, now: now)
        let reason = issue ?? status.reason
        if detail != reason { detail = reason }
        if activity != status.activity { activity = status.activity }
        if recoveryIssue != status.recoveryIssue { recoveryIssue = status.recoveryIssue }
        if trialDeadline != status.trialDeadline { trialDeadline = status.trialDeadline }

        let incidents = status.recentIncidents ?? (status.recentEvents ?? []).map {
            GuardIncident(date: $0.date, title: $0.message)
        }
        if recentIncidents != incidents { recentIncidents = incidents }
        if lastTrial != status.lastTrial { lastTrial = status.lastTrial }
        let outdated = (status.helperRevision ?? 0) < FirewallConstants.helperRevision
        if helperNeedsUpdate != outdated { helperNeedsUpdate = outdated }
        let approval = status.needsServerApproval == true
        if needsServerApproval != approval { needsServerApproval = approval }
        if serverApproval != status.serverApproval { serverApproval = status.serverApproval }
        let countryReview = status.needsCountryReview == true
        if needsCountryReview != countryReview { needsCountryReview = countryReview }
        let check = status.mode == .allowed && issue == nil ? status.checkedAt : nil
        if lastCheck != check { lastCheck = check }

        let next: State
        switch status.mode {
        case .off: next = .setup
        case .checking: next = .checking
        case .allowed:
            next = issue == nil ? .allowed : .error
            if let check {
                let remaining = HealthTiming.staleAfter - now.timeIntervalSince(check)
                confirmationExpiry = Task { [weak self] in
                    try? await Task.sleep(nanoseconds: UInt64(remaining * 1_000_000_000))
                    guard !Task.isCancelled, let self, self.state == .allowed else { return }
                    self.detail = "Подтверждение страны выхода истекло"
                    self.activity = nil
                    self.lastCheck = nil
                    self.state = .error
                    self.updateAlerts()
                }
            }
        case .locked: next = issue == nil ? .blocked : .error
        case .error: next = .error
        }
        if state != next { state = next }
        updateAlerts()
    }

    func changeCountry(_ code: String) async throws {
        guard canSelectCountry else { throw GuardError.unavailable("Дождитесь подтверждения состояния защиты или завершения пробного режима.") }
        guard code != selectedCountry else { return }
        busy = true
        statusRevision = UUID()
        defer { busy = false }
        if !HelperInstaller.exists { try HelperInstaller.install() }
        let status = try await client.call(.selectCountry(code))
        apply(status)
        guard status.selectedCountry == code else { throw GuardError.unavailable(status.reason) }
    }

    func suggestedHappCountry() -> String? {
        let url = FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Preferences/com.happ.plist")
        guard let data = try? Data(contentsOf: url),
              let preferences = try? PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any],
              let label = preferences["Preferences.lastServerName"] as? String else { return nil }
        return CountryCatalog.suggestion(from: label)
    }

    private func reportServiceUnavailable() {
        clearUnconfirmedProtection()
        state = .error
        detail = "Нет связи со службой. Состояние защиты не подтверждено"
        updateAlerts()
    }

    private func clearUnconfirmedProtection() {
        protectionStatusUncertain = true
        confirmationExpiry?.cancel()
        confirmationExpiry = nil
        lastCheck = nil
        activity = nil
        recoveryIssue = nil
        needsServerApproval = false
        serverApproval = nil
        needsCountryReview = false
    }

    private func updateAlerts() {
        let active = protectionEnabled && trialDeadline == nil
        let hasProblem = active && (state == .blocked || state == .error || recoveryIssue == .systemRequestFailed)
        let now = Date()
        let immediate = needsServerApproval || needsCountryReview || recoveryIssue == .networkPolicyViolation
        let reason = state == .error ? detail : recoveryIssue?.message ?? detail
        let event = alertState.observe(hasProblem ? reason : nil, immediate: immediate, now: now)
        let prolonged = alertState.isProlonged(at: now)
        if recoveryNeedsAttention != prolonged { recoveryNeedsAttention = prolonged }
        if let event, notificationsEnabled {
            notifications.sendAttention(state == .error ? event : recoveryAdvice ?? event)
        }
    }

    func updateHelper() {
        guard helperNeedsUpdate, !busy, !preview, trialDeadline == nil else { return }
        busy = true
        statusRevision = UUID()
        defer { busy = false }
        do {
            try HelperInstaller.install()
            client.disconnect()
            lastStatus = nil
            state = .loading
        } catch { showNotice(error.localizedDescription) }
    }

    func setNotifications(_ enabled: Bool) {
        guard !preview, !changingNotifications, notificationsEnabled != enabled else { return }
        if !enabled {
            notifications.enabled = false
            notificationsEnabled = false
            notifications.clear()
            return
        }
        changingNotifications = true
        Task {
            defer { changingNotifications = false }
            do {
                let granted = try await notifications.requestPermission()
                notifications.enabled = granted
                notificationsEnabled = granted
                if !granted {
                    showNotice("Разрешите Claude Guard в разделе «Уведомления» настроек macOS.")
                }
            } catch {
                showNotice("Не удалось включить уведомления.")
            }
        }
    }

    private func showNotice(_ message: String) {
        noticeTask?.cancel()
        notice = message
        noticeTask = Task { [weak self] in
            try? await Task.sleep(nanoseconds: 5_000_000_000)
            if !Task.isCancelled { self?.notice = nil }
        }
    }

    func toggle() {
        guard canChangeProtection else { return }
        if protectionEnabled { disableProtection(); return }
        recheck()
    }
    func startTrial() {
        guard canChangeProtection, !protectionEnabled else { return }
        presentDialog?(.confirmation(title: "Пробный режим на 45 секунд",
                                     message: "Подключите HAPP. Claude Guard проверит страну выхода и на 45 секунд включит защиту для всего Mac. Затем защита выключится автоматически.",
                                     button: "Начать", role: nil, action: { [weak self] in
            self?.recheck(trial: true)
        }))
    }

    private func recheck(trial: Bool = false) {
        guard canChangeProtection, trialDeadline == nil, !trial || !protectionEnabled else { return }
        busy = true
        startingTrial = trial
        statusRevision = UUID()
        Task {
            defer { busy = false; startingTrial = false }
            do {
                if !HelperInstaller.exists {
                    detail = "macOS запросит разрешение на установку фоновой службы"
                    try HelperInstaller.install()
                    installed = true
                    try? SMAppService.mainApp.register()
                }
                state = .checking
                activity = .checkingCountry
                recoveryIssue = nil
                detail = "Проверяем страну выхода через HAPP"
                await runProtectionCommand(trial ? .trial45 : .enable)
            } catch {
                showNotice(error.localizedDescription)
            }
        }
    }
    var showsHappApproval: Bool {
        state == .blocked && protectionEnabled && needsServerApproval && !helperNeedsUpdate
            && trialDeadline == nil && serverApproval != nil
    }

    var canApproveHappServer: Bool { showsHappApproval && canChangeProtection }

    func approveHappServer() {
        guard canApproveHappServer, let candidate = serverApproval else { return }
        let change = candidate.serverChanged ? "Выбран другой сервер HAPP." : "У прежнего сервера появились новые адреса."
        let name = candidate.serverName.map { "\nСервер «\($0)»." } ?? ""
        let message = change + name + "\nАдресов в проверке: \(candidate.peerCount). Доступ откроется после проверки страны выхода."
        presentDialog?(.confirmation(title: "Проверить сервер HAPP?",
                                     message: message,
                                     button: "Проверить", role: nil, action: { [weak self] in
            self?.confirmHappServer(candidate)
        }))
    }

    private func confirmHappServer(_ candidate: HappApprovalCandidate) {
        guard canApproveHappServer, serverApproval?.id == candidate.id else {
            showNotice("Кандидат HAPP изменился или устарел. Откройте подтверждение заново.")
            return
        }
        busy = true
        statusRevision = UUID()
        Task {
            defer { busy = false }
            await runProtectionCommand(.approveHappServer(candidate.id))
            if needsServerApproval {
                showNotice("Кандидат HAPP изменился или устарел. Откройте подтверждение заново.")
            }
        }
    }
    func checkNetwork() {
        guard !checkingNetwork else { return }
        checkingNetwork = true
        showNotice("Проверяем системный выход, IPv4, IPv6 и DNS…")
        Task {
            defer { checkingNetwork = false }
            do {
                let snapshot = try await client.call(.checkNetwork)
                guard let checks = snapshot.networkChecks else {
                    showNotice("Обновите фоновую службу для сетевой проверки.")
                    return
                }
                noticeTask?.cancel()
                notice = nil
                presentDialog?(.network(checks))
            } catch {
                showNotice("Не удалось выполнить сетевую проверку.")
            }
        }
    }

    func showDiagnosticsReport() {
        Task {
            do {
                let status: FirewallStatus
                if preview {
                    status = FirewallStatus(mode: .off, enabled: false, reason: "", rulesVerified: false,
                                            lastTrial: lastTrial)
                } else {
                    status = try await client.call(.status)
                }
                let text = GuardPublicReport.make(appVersion: appVersion, status: status)
                presentDialog?(.diagnostics(text))
            } catch { showNotice("Не удалось получить состояние защиты") }
        }
    }

    func copyReport(_ report: String) {
        do {
            try copyToPasteboard(report)
            showNotice("Краткий отчёт скопирован")
        } catch { showNotice(error.localizedDescription) }
    }

    func confirmFullDiagnostics() {
        presentDialog?(.confirmation(title: "Скопировать полную диагностику?",
                                     message: "Она может содержать сетевые адреса и записи журнала. Проверьте содержимое перед отправкой.",
                                     button: "Скопировать", role: nil, action: { [weak self] in
            self?.copyDiagnostics()
        }))
    }

    private var appVersion: String { Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "" }

    private func copyToPasteboard(_ text: String) throws {
        NSPasteboard.general.clearContents()
        guard NSPasteboard.general.setString(text, forType: .string) else {
            throw GuardError.unavailable("Не удалось скопировать")
        }
    }

    private func copyDiagnostics() {
        Task {
            do {
                let snapshot = try await client.call(.diagnostics)
                let text = "Claude Guard " + appVersion
                    + "\n" + ISO8601DateFormatter().string(from: Date()) + "\n" + snapshot.reason
                try copyToPasteboard(text)
                showNotice("Диагностика скопирована")
            } catch { showNotice("Не удалось получить диагностику") }
        }
    }
    private func disableProtection() {
        presentDialog?(.confirmation(title: "Выключить защиту?",
                                     message: "Все приложения снова смогут подключаться напрямую, в том числе без HAPP.",
                                     button: "Выключить", role: .destructive, action: { [weak self] in
            self?.confirmDisableProtection()
        }))
    }

    private func confirmDisableProtection() {
        guard protectionEnabled, canChangeProtection else { return }
        busy = true
        statusRevision = UUID()
        Task {
            defer { busy = false }
            await runProtectionCommand(.disable)
        }
    }

    private func runProtectionCommand(_ request: FirewallRequest) async {
        defer { statusRevision = UUID() }
        do {
            let status = try await ProtectionCommand.resolve(send: {
                try await client.call(request)
            }, refreshing: {
                statusRevision = UUID()
                startingTrial = false
                clearUnconfirmedProtection()
                state = .loading
                detail = "Уточняем результат команды…"
            }, readStatus: {
                try await client.call(.status)
            })
            apply(status)
        } catch {
            reportServiceUnavailable()
        }
    }
    func remove() {
        guard !busy else { return }
        presentDialog?(.confirmation(title: "Удалить фоновую службу?",
                                     message: "Защита будет выключена. macOS запросит разрешение администратора.",
                                     button: "Удалить", role: .destructive, action: { [weak self] in
            self?.confirmRemove()
        }))
    }

    private func confirmRemove() {
        guard installed, !busy else { return }
        statusRevision = UUID()
        do {
            try HelperInstaller.uninstall()
            installed = false; protectionEnabled = false; state = .setup; detail = "Служба удалена"
            protectionStatusUncertain = false
            lastCheck = nil
            activity = nil
            recoveryIssue = nil
            trialDeadline = nil
            recentIncidents = []
            lastTrial = nil
            needsServerApproval = false
            serverApproval = nil
            needsCountryReview = false
            helperNeedsUpdate = false
            updateAlerts()
            try? SMAppService.mainApp.unregister()
        } catch { detail = error.localizedDescription }
    }
}
