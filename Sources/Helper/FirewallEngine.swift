import Foundation

actor FirewallEngine {
    private let installation: HelperInstallation
    private let firewall = PFController()
    private let journal = GuardJournal()
    private var stored: PersistentFirewall
    private var stateUnreadable = false
    private var value = FirewallStatus(mode: .off, enabled: false, reason: "Защита выключена", rulesVerified: false)
    private var revision = UUID()
    private var probeInProgress = false
    private var recoveryWanted = false
    private var sleeping = false
    private var lastRouteIssue: String?
    private var pendingApproval: PendingHappApproval?
    private var reconnectAfterNetworkChange = false
    private var nextReconnect = Date.distantPast
    private var selectedCountry: String {
        guard let code = stored.selectedCountry, CountryCatalog.codes.contains(code) else { return CountryCatalog.defaultCode }
        return code
    }
    private var home: URL { URL(fileURLWithPath: installation.home) }
    private var failures = 0
    private var nextCountryCheck = Date.distantPast
    private var nextRepair = Date.distantPast
    private var expiryTask: Task<Void, Never>?

    init(installation: HelperInstallation) {
        self.installation = installation
        do {
            let saved = try RootDisk.load(PersistentFirewall.self, from: RootDisk.stateURL)
            stored = saved
            stateUnreadable = saved.enabled && saved.pin == nil
        } catch let error as CocoaError where error.code == .fileReadNoSuchFile || error.code == .fileNoSuchFile {
            stored = PersistentFirewall()
            // A new installation may legitimately have no saved state.
            let config = try? String(contentsOfFile: "/etc/pf.conf", encoding: .utf8)
            stateUnreadable = config.map { $0.contains(FirewallRules.begin) } ?? true
        } catch {
            stored = PersistentFirewall()
            stateUnreadable = true
        }
    }

    func bootstrap() {
        if stateUnreadable {
            value = FirewallStatus(mode: .error, enabled: stored.enabled,
                                   reason: "Не удалось прочитать состояние защиты. Проверьте диагностику.",
                                   rulesVerified: false)
            journal.record("error", value.reason)
            return
        }
        guard stored.enabled, let pin = stored.pin else { return }
        do {
            if let trial = stored.trialID, let deadline = stored.trialDeadline, deadline <= Date() {
                _ = expireTrial(trial)
                return
            }
            guard try withPFMutation({ try firewall.installLocked(pin: pin, state: &stored) }) else { return }
            recoveryWanted = true
            reconnectAfterNetworkChange = true
            nextReconnect = Date().addingTimeInterval(3)
            value = FirewallStatus(mode: .locked, enabled: true, reason: "После запуска проверяем HAPP и страну выхода…",
                                   rulesVerified: true, activity: .waitingForHapp)
            journal.record("boot_locked", "Блокировка активна до новой проверки HAPP")
        } catch { failed(error) }
    }

    func diagnostics() -> Data {
        var snapshot = value
        snapshot.selectedCountry = selectedCountry
        snapshot.reason = firewall.diagnostics() + "\nevents:\n" + journal.text()
        return (try? JSONEncoder().encode(snapshot)) ?? Data()
    }
    func status() -> Data {
        _ = reconcileExternalDisable()
        var snapshot = value
        snapshot.enabled = stored.enabled
        snapshot.selectedCountry = selectedCountry
        if let issue = snapshot.confirmationIssue(expectedCountry: selectedCountry, now: Date()) {
            snapshot.mode = .error
            snapshot.reason = issue
            snapshot.activity = nil
        }
        snapshot.recentEvents = journal.recent()
        snapshot.recentIncidents = journal.recentIncidents()
        snapshot.helperRevision = FirewallConstants.helperRevision
        snapshot.trialDeadline = stored.trialDeadline
        if snapshot.mode == .locked, snapshot.needsServerApproval == true,
           let pendingApproval, Date() < pendingApproval.expiresAt {
            snapshot.serverApproval = pendingApproval.candidate
        }
        return (try? JSONEncoder().encode(snapshot)) ?? Data()
    }

    func selectCountry(_ code: String) -> Data {
        _ = reconcileExternalDisable()
        guard !stateUnreadable else { return status() }
        guard stored.trialID == nil, CountryCatalog.codes.contains(code), selectedCountry != code else { return status() }
        revision = UUID()
        if stored.enabled {
            lock("Страна изменена. Проверяем выход через HAPP…", automatic: true, activity: .waitingForHapp)
            guard value.mode == .locked, (try? firewall.verified()) == true else { return status() }
        } else {
            value = FirewallStatus(mode: .off, enabled: false, reason: "Защита выключена", rulesVerified: false)
        }
        var updated = stored
        updated.selectedCountry = code
        do {
            guard try withPFMutation({
                try RootDisk.save(updated, to: RootDisk.stateURL)
                stored = updated
            }) else { return status() }
            journal.record("country_selected", code)
            nextCountryCheck = .distantPast
        } catch {
            failed(error)
        }
        return status()
    }

    func checkNetwork() async -> Data {
        guard value.mode == .allowed, let pin = stored.pin, (try? firewall.verified()) == true else {
            return diagnosticResult([NetworkCheck(title: "Сетевая проверка", result: "Включите защиту и дождитесь подтверждения страны выхода")])
        }
        let snapshot = revision
        let results = await NetworkSelfCheck.run(tunnel: pin.tunnelInterface, expectedCountry: selectedCountry)
        guard snapshot == revision, value.mode == .allowed else {
            return diagnosticResult([NetworkCheck(title: "Сетевая проверка", result: "Сеть или защита изменились. Повторите проверку")])
        }
        if let violation = NetworkCheck.violation(in: results) {
            blockForNetworkViolation(violation)
            return diagnosticResult(results)
        }
        guard (try? firewall.verified()) == true else {
            return diagnosticResult([NetworkCheck(title: "Сетевая проверка", result: "Не удалось подтвердить актуальные правила PF")])
        }
        if let system = results.first { recordSystemCheck(system) }
        return diagnosticResult(results)
    }

    private func diagnosticResult(_ results: [NetworkCheck]) -> Data {
        var snapshot = value
        snapshot.selectedCountry = selectedCountry
        snapshot.networkChecks = results
        return (try? JSONEncoder().encode(snapshot)) ?? Data()
    }

    func enable(trial: Bool = false, trialSeconds: TimeInterval = 20, approvalID: UUID? = nil) async -> Data {
        _ = reconcileExternalDisable()
        guard !stateUnreadable else { return status() }
        guard !sleeping, !probeInProgress, stored.trialID == nil, !trial || !stored.enabled else { return status() }
        let approval: PendingHappApproval?
        if let approvalID {
            guard stored.enabled, value.mode == .locked, value.rulesVerified, value.needsServerApproval == true,
                  let pendingApproval, pendingApproval.candidate.id == approvalID,
                  Date() < pendingApproval.expiresAt else { return status() }
            approval = pendingApproval
        } else {
            guard !stored.enabled else { return status() }
            approval = nil
        }
        probeInProgress = true
        defer { probeInProgress = false }
        let previous = stored
        var mutated = false
        let current = UUID(); revision = current
        do {
            let approved: HappPin
            if let approval {
                approved = approval.pin
            } else {
                value.mode = .checking
                value.reason = "Проверяем HAPP и страну выхода"
                value.activity = .checkingCountry
                value.recoveryIssue = nil
                journal.record("enable_attempt", trial ? "Пробный режим" : "Обычный режим")
                let before = try capture()
                try FirewallRules.validate(before)
                _ = try await HappMonitor.verifyCountry(selectedCountry)
                guard revision == current else { return status() }
                let after = try capture()
                guard HappMonitor.sameIdentity(before, after) else {
                    throw FirewallFailure.command("HAPP переключился во время проверки")
                }
                approved = HappPin(serverID: after.serverID, processID: after.processID, processBirth: after.processBirth,
                                   peers: before.peers.union(after.peers), tunnelInterface: after.tunnelInterface)
                try FirewallRules.validate(approved)
            }
            guard try withPFMutation({
                if let approval, let approvalID {
                    let observed = try? HappMonitor.approvalPin(home: home)
                    guard let observed, approval.matches(id: approvalID, observed: observed, now: Date()) else {
                        refreshApproval(observed: observed)
                        return
                    }
                    pendingApproval = nil
                    value.needsServerApproval = nil
                    journal.record("enable_attempt", "Ручное подтверждение кандидата HAPP")
                }
                stored.enabled = true; stored.pin = approved
                recoveryWanted = true
                if trial {
                    stored.trialID = UUID(); stored.trialDeadline = Date().addingTimeInterval(min(45, max(10, trialSeconds)))
                } else { stored.trialID = nil; stored.trialDeadline = nil }
                if let trialID = stored.trialID { try launchRecovery(trialID, seconds: min(45, max(10, trialSeconds))) }
                try RootDisk.save(stored, to: RootDisk.stateURL)
                mutated = true
                try firewall.installLocked(pin: approved, state: &stored)
            }), mutated else { return status() }
            if trial { journal.record("trial_started", "Таймер запущен, прямой выход заблокирован") }
            value.mode = .locked
            value.enabled = true
            value.rulesVerified = true
            value.reason = "Интернет заблокирован · проверяем страну выхода"
            value.activity = .checkingCountry
            _ = try await HappMonitor.verifyCountry(selectedCountry)
            guard revision == current else { return status() }
            guard HappMonitor.sameRoute(try capture(permitNoConnections: true, includeConnecting: approval != nil),
                                        approved: approved) else {
                throw FirewallFailure.command("Маршрут HAPP изменился во время проверки")
            }
            try allow(approved, restored: previous.enabled)
        } catch {
            guard revision == current else { return status() }
            if !mutated { stored = previous }
            journal.record("enable_failed", error.localizedDescription)
            if mutated { countryFailure(error) } else {
                failed(error)
                if case CountryCheckFailure.proxyUnavailable = error {
                    setRecoveryIssue(.happUnavailable, detail: error.localizedDescription)
                } else if error is CountryCheckFailure {
                    setRecoveryIssue(.countryUnconfirmed, detail: error.localizedDescription)
                } else if (try? capture(permitNoConnections: true)) == nil {
                    setRecoveryIssue(hasDefaultNetwork() ? .happUnavailable : .networkUnavailable, detail: error.localizedDescription)
                }
            }
        }
        return status()
    }

    func testHealthFailure() -> Data {
        guard stored.trialID != nil, value.mode == .allowed else { return status() }
        countryFailure(CountryCheckFailure.unavailable("Диагностический тайм-аут (только пробный режим)"))
        return status()
    }

    func testHealthExpiry() -> Data {
        guard stored.trialID != nil, value.mode == .allowed else { return status() }
        value.checkedAt = Date().addingTimeInterval(-HealthTiming.staleAfter - 1)
        countryFailure(CountryCheckFailure.unavailable("Диагностическое истечение проверки DE (только пробный режим)"))
        return status()
    }

    func block(_ reason: String = "Интернет заблокирован вручную") -> Data {
        lock(reason, automatic: false)
        return status()
    }

    func networkChanged(_ detail: String) {
        guard stored.enabled, !sleeping else { return }
        let wifi = detail.contains("/AirPort")
        let physicalChange = wifi || detail.hasPrefix("NWPath:") || detail.contains("/Global/IPv4")
            || detail.contains("/Global/IPv6") || detail.contains("/Interface/en")
        if physicalChange, !reconnectAfterNetworkChange {
            reconnectAfterNetworkChange = true
            nextReconnect = max(nextReconnect, Date().addingTimeInterval(3))
        }
        let reason = wifi ? "Подключение Wi-Fi изменилось. Проверяем HAPP…" : "Сеть изменилась. Проверяем HAPP…"
        if value.mode != .locked || value.reason != reason {
            journal.record(wifi ? "wifi_changed" : "network_event", detail)
        }
        let activity: FirewallActivity
        if detail.hasPrefix("NWPath: unsatisfied") {
            activity = .waitingForNetwork
        } else if value.activity == .reconnectingHapp && Date() < nextReconnect {
            activity = .reconnectingHapp
        } else {
            activity = .waitingForHapp
        }
        lock(reason, automatic: recoveryWanted, activity: activity)
    }

    func willSleep() {
        sleeping = true
        guard stored.enabled else { return }
        journal.record("sleep", "Перед сном закрываем доступ")
        lock("Mac переходит в сон", automatic: recoveryWanted)
    }

    func didWake() {
        sleeping = false
        guard stored.enabled else { return }
        if let trial = stored.trialID, let deadline = stored.trialDeadline, deadline <= Date() {
            _ = expireTrial(trial)
            return
        }
        journal.record("wake", "После сна нужна новая проверка HAPP")
        reconnectAfterNetworkChange = true
        nextReconnect = max(nextReconnect, Date().addingTimeInterval(3))
        lock("Mac вышел из сна. Проверяем HAPP…", automatic: recoveryWanted, activity: .waitingForHapp)
        nextCountryCheck = .distantPast
    }

    func expireTrial(_ trial: UUID?) -> Data {
        guard let trial, stored.isExpiredTrial(trial) else { return status() }
        let result = disable(expiredTrial: trial)
        if !stored.enabled { RootInstaller.ensureHappConnected(installation) }
        return result
    }

    func disable(expiredTrial: UUID? = nil) -> Data {
        do {
            try RootDisk.withPFOperation {
                guard FileManager.default.fileExists(atPath: RootDisk.installationURL.path) else {
                    throw FirewallFailure.command("Фоновая служба удалена")
                }
                if reconcileExternalDisable() { return }
                if let expiredTrial {
                    let disk = try RootDisk.load(PersistentFirewall.self, from: RootDisk.stateURL)
                    guard disk.isExpiredTrial(expiredTrial) else { return }
                }
                cancelRecovery()
                let wasTrial = stored.trialID != nil
                try firewall.disable(state: &stored)
                markDisabled()
                journal.record(wasTrial ? "trial_ended" : "disabled", "Правила Claude Guard сняты")
            }
        } catch { failed(error) }
        return status()
    }

    private func markDisabled() {
        cancelRecovery()
        stateUnreadable = false
        value = FirewallStatus(mode: .off, enabled: false, reason: "Защита выключена", rulesVerified: false)
    }

    private func cancelRecovery() {
        revision = UUID(); recoveryWanted = false; expiryTask?.cancel()
        pendingApproval = nil
        reconnectAfterNetworkChange = false
        nextReconnect = .distantPast
    }

    @discardableResult
    private func reconcileExternalDisable() -> Bool {
        guard let disk = try? RootDisk.load(PersistentFirewall.self, from: RootDisk.stateURL),
              !disk.enabled, stored.enabled || disk.disableID != stored.disableID else { return false }
        stored = disk
        markDisabled()
        return true
    }

    private func withPFMutation(_ operation: () throws -> Void) throws -> Bool {
        try RootDisk.withPFOperation {
            guard FileManager.default.fileExists(atPath: RootDisk.installationURL.path) else {
                throw FirewallFailure.command("Фоновая служба удалена")
            }
            guard !reconcileExternalDisable() else { return false }
            try operation()
            return true
        }
    }

    func tick() async {
        guard !stateUnreadable, stored.enabled, !sleeping else { return }
        if reconcileExternalDisable() { return }
        // The independent watchdog also checks the trial ID before rolling back.
        if let trial = stored.trialID, let deadline = stored.trialDeadline, deadline <= Date() {
            _ = expireTrial(trial); return
        }
        do {
            guard try firewall.verified() else { throw FirewallFailure.command("Нет подтверждённых правил firewall") }
        } catch {
            value = FirewallStatus(mode: .error, enabled: true,
                                   reason: "Не удалось подтвердить правила защиты", rulesVerified: false)
            guard Date() >= nextRepair, let pin = stored.pin else { return }
            nextRepair = Date().addingTimeInterval(5)
            journal.record("firewall_changed", error.localizedDescription)
            do {
                revision = UUID()
                guard try withPFMutation({ try firewall.installLocked(pin: pin, state: &stored) }) else { return }
                value = FirewallStatus(mode: .locked, enabled: true, reason: "Firewall восстановлен. Повторная проверка HAPP…",
                                       rulesVerified: true, activity: .waitingForHapp)
                nextCountryCheck = Date()
            } catch { failed(error) }
            return
        }
        guard !probeInProgress, let pin = stored.pin else { return }
        guard value.mode == .allowed || (recoveryWanted && Date() >= nextCountryCheck) else { return }

        let observed: HappPin
        do {
            let selected = try HappMonitor.selectedServer(home: home)
            guard selected == pin.serverID else {
                waitForRoute("server_changed", "В HAPP выбран другой сервер. Подтвердите его в меню.", approval: true)
                refreshApproval(observed: stored.trialID == nil ? try? HappMonitor.approvalPin(home: home) : nil)
                return
            }
            observed = try capture(permitNoConnections: true)
        } catch {
            let networkReady = hasDefaultNetwork()
            let activity: FirewallActivity
            if !networkReady {
                activity = .waitingForNetwork
            } else if value.activity == .reconnectingHapp && Date() < nextReconnect {
                activity = .reconnectingHapp
            } else {
                activity = .waitingForHapp
            }
            let issue: FirewallRecoveryIssue = networkReady ? .happUnavailable : .networkUnavailable
            waitForRoute(issue.event, issue.message, activity: activity)
            value.recoveryIssue = issue
            if networkReady { tryReconnectHapp(pin, networkReady: true) }
            return
        }

        guard let candidate = pin.recoveryCandidate(observed: observed) else {
            waitForRoute("entry_changed", "Изменились адреса сервера HAPP. Подтвердите его в меню.", approval: true)
            refreshApproval(observed: stored.trialID == nil ? try? HappMonitor.approvalPin(home: home) : nil)
            return
        }
        pendingApproval = nil
        value.needsServerApproval = nil

        if value.mode == .allowed, !HappMonitor.sameRoute(observed, approved: pin) {
            lock("HAPP переподключился. Проверяем страну выхода…", automatic: true, activity: .checkingCountry)
        }
        lastRouteIssue = nil
        guard recoveryWanted, Date() >= nextCountryCheck else { return }
        probeInProgress = true
        defer { probeInProgress = false }
        let current = revision
        if value.mode == .locked { value.activity = .checkingCountry }
        do {
            _ = try await HappMonitor.verifyCountry(selectedCountry)
            guard revision == current, stored.enabled, !sleeping else { return }
            guard let confirmed = try? capture(permitNoConnections: true),
                  HappMonitor.sameRoute(confirmed, approved: candidate) else {
                lock("Маршрут изменился во время проверки. Проверяем снова…", automatic: true)
                return
            }
            if value.mode != .allowed {
                try allow(candidate, restored: true)
            } else {
                let retrySystem = value.recoveryIssue == .systemRequestFailed
                failures = 0
                let checkedAt = Date()
                value.checkedAt = checkedAt
                value.reason = "HAPP работает · прямой выход заблокирован"
                value.activity = nil
                if retrySystem {
                    verifySystemExit()
                } else {
                    value.recoveryIssue = nil
                }
                armExpiry(checkedAt)
                nextCountryCheck = Date().addingTimeInterval(HealthTiming.countryInterval)
            }
        } catch {
            guard revision == current, stored.enabled else { return }
            countryFailure(error)
            if case CountryCheckFailure.proxyUnavailable = error {
                tryReconnectHapp(pin, proxyFailed: true)
            } else if case CountryCheckFailure.noEvidence = error {
                tryReconnectHapp(pin)
            }
        }
    }

    private func tryReconnectHapp(_ pin: HappPin, networkReady: Bool = false, proxyFailed: Bool = false) {
        guard reconnectAfterNetworkChange || proxyFailed, recoveryWanted, !sleeping, value.mode == .locked,
              Date() >= nextReconnect,
              (try? HappMonitor.selectedServer(home: home)) == pin.serverID,
              networkReady || hasDefaultNetwork() else { return }
        value.activity = .reconnectingHapp
        nextReconnect = Date().addingTimeInterval(15)
        journal.record("happ_reconnect", proxyFailed
            ? "Прокси не ответил на геопроверку. Запрашиваем подключение прежнего сервера"
            : "Запрашиваем подключение прежнего сервера после возврата сети")
        if RootInstaller.connectHapp(installation) {
            journal.record("happ_reconnect_sent", "Система приняла команду подключения HAPP")
        } else {
            value.activity = .waitingForHapp
            journal.record("happ_reconnect_failed", "Не удалось передать команду подключения HAPP")
        }
    }

    private func hasDefaultNetwork() -> Bool {
        for args in [["-n", "get", "default"], ["-n", "get", "-inet6", "default"]] {
            guard let output = try? HappMonitor.command("/sbin/route", args) else { continue }
            if output.split(whereSeparator: \.isNewline).contains(where: { line in
                let parts = line.split(whereSeparator: \.isWhitespace)
                guard parts.count >= 2, parts[0] == "interface:" else { return false }
                return parts[1] != "lo0" && !parts[1].hasPrefix("utun")
            }) { return true }
        }
        return false
    }

    private func waitForRoute(_ event: String, _ reason: String, approval: Bool = false, activity: FirewallActivity? = nil) {
        if lastRouteIssue != event { journal.record(event, reason) }
        lastRouteIssue = event
        if value.mode != .locked || value.reason != reason { lock(reason, automatic: true) }
        value.needsServerApproval = approval
        if !approval { pendingApproval = nil }
        if value.mode == .locked { value.activity = activity }
        nextCountryCheck = Date().addingTimeInterval(2)
    }

    private func refreshApproval(observed: HappPin?) {
        let now = Date()
        guard let observed, let approved = stored.pin, value.mode == .locked, value.rulesVerified else {
            pendingApproval = nil
            return
        }
        if let pendingApproval, pendingApproval.matches(id: pendingApproval.candidate.id, observed: observed, now: now) {
            return
        }
        let name = HappMonitor.selectedServerName(home: home, serverID: observed.serverID)
        pendingApproval = PendingHappApproval(observed: observed, approved: approved, now: now, serverName: name)
    }

    private func capture(permitNoConnections: Bool = false, includeConnecting: Bool = false) throws -> HappPin {
        try HappMonitor.capturePin(home: home, permitNoConnections: permitNoConnections, includeConnecting: includeConnecting)
    }

    private func allow(_ pin: HappPin, restored: Bool) throws {
        guard try withPFMutation({
            if let trial = stored.trialID, stored.isExpiredTrial(trial) {
                throw FirewallFailure.command("Время пробного режима истекло")
            }
            if stored.pin != pin {
                stored.pin = pin
                try RootDisk.save(stored, to: RootDisk.stateURL)
            }
            try firewall.setAccess(pin: pin, allowed: true)
        }) else { return }
        failures = 0
        recoveryWanted = true
        reconnectAfterNetworkChange = false
        nextReconnect = .distantPast
        lastRouteIssue = nil
        let checkedAt = Date()
        nextCountryCheck = checkedAt.addingTimeInterval(HealthTiming.countryInterval)
        value = FirewallStatus(mode: .allowed, enabled: true, reason: "HAPP работает · прямой выход заблокирован",
                               country: selectedCountry, checkedAt: checkedAt, rulesVerified: true)
        armExpiry(checkedAt)
        journal.record(restored ? "restored" : "allowed", "Два подтверждения \(selectedCountry); \(pin.peers.count) адресов VPN, \(pin.tunnelInterface)")
        verifySystemExit()
    }

    private func verifySystemExit() {
        let expected = selectedCountry
        let current = revision
        Task {
            let result = await Task.detached { NetworkSelfCheck.systemExit(expectedCountry: expected) }.value
            guard current == revision, value.mode == .allowed else { return }
            if result.outcome == .violation {
                blockForNetworkViolation(result)
                return
            }
            guard value.activity == nil else { return }
            recordSystemCheck(result)
        }
    }

    private func recordSystemCheck(_ result: NetworkCheck) {
        if result.outcome == .timedOut || result.outcome == .unavailable || result.outcome == .inconclusive {
            setRecoveryIssue(.systemRequestFailed, detail: result.result)
        } else if result.outcome == .confirmed, value.recoveryIssue == .systemRequestFailed {
            value.recoveryIssue = nil
        }
    }

    private func blockForNetworkViolation(_ result: NetworkCheck) {
        lock("Доступ заблокирован · \(result.result)", automatic: false)
        guard stored.enabled else { return }
        setRecoveryIssue(.networkPolicyViolation, detail: result.title + ": " + result.result)
    }

    private func setRecoveryIssue(_ issue: FirewallRecoveryIssue, detail: String) {
        if value.recoveryIssue != issue { journal.record(issue.event, detail) }
        value.recoveryIssue = issue
    }

    private func armExpiry(_ checkedAt: Date) {
        expiryTask?.cancel()
        expiryTask = Task { [weak self] in
            try? await Task.sleep(nanoseconds: UInt64(HealthTiming.staleAfter * 1_000_000_000))
            guard !Task.isCancelled else { return }
            await self?.expireCountry(checkedAt)
        }
    }
    private func expireCountry(_ checkedAt: Date) {
        guard stored.enabled, value.mode == .allowed, value.checkedAt == checkedAt else { return }
        journal.record("country_expired", "Нет нового подтверждения страны в течение 60 секунд")
        lock("Не удалось обновить проверку страны за 60 секунд. Проверяем повторно…",
             automatic: true, activity: .retryingCountry)
        setRecoveryIssue(.countryUnconfirmed, detail: "Подтверждение страны истекло")
    }
    private func countryFailure(_ error: Error) {
        failures += 1
        let previousIssue = value.recoveryIssue
        journal.record("country_failed", error.localizedDescription)
        if case CountryCheckFailure.unexpectedCountry = error {
            lock("Страна выхода не совпадает с выбранной. Доступ заблокирован", automatic: true)
            if previousIssue != .countryUnconfirmed { journal.record(FirewallRecoveryIssue.countryUnconfirmed.event, error.localizedDescription) }
            value.recoveryIssue = .countryUnconfirmed
            value.needsCountryReview = true
            nextCountryCheck = Date().addingTimeInterval(HealthTiming.retryDelay(attempt: failures))
            return
        }
        let sameSession: Bool
        if let pin = stored.pin, let observed = try? capture(permitNoConnections: true) {
            sameSession = HappMonitor.sameRoute(observed, approved: pin)
        } else { sameSession = false }
        if case CountryCheckFailure.unavailable = error,
           HealthTiming.mayKeepVerifiedSession(checkedAt: value.checkedAt, now: Date(),
                                               sameSession: sameSession, allowed: value.mode == .allowed) {
            value.reason = "Страна подтверждена недавно · повторяем проверку страны"
            value.activity = .retryingCountry
            setRecoveryIssue(.countryUnconfirmed, detail: error.localizedDescription)
            nextCountryCheck = Date().addingTimeInterval(HealthTiming.retryDelay(attempt: failures))
            journal.record("country_retry", "Прежняя проверенная сессия HAPP; прямой выход по-прежнему запрещён")
            return
        }
        var issue = FirewallRecoveryIssue.countryUnconfirmed
        if case CountryCheckFailure.proxyUnavailable = error {
            issue = hasDefaultNetwork() ? .happUnavailable : .networkUnavailable
        } else if case CountryCheckFailure.noEvidence = error {
            if !hasDefaultNetwork() {
                issue = .networkUnavailable
            } else if (try? HappMonitor.command("/usr/bin/nc", ["-z", "-G", "1", "127.0.0.1", String(GuardConstants.happPort)])) == nil {
                issue = .happUnavailable
            }
        }
        let activity: FirewallActivity = issue == .happUnavailable ? .waitingForHapp
            : issue == .networkUnavailable ? .waitingForNetwork : .retryingCountry
        let reason = issue == .countryUnconfirmed ? "Проверка страны временно не прошла. Повторяем автоматически…" : issue.message
        lock(reason, automatic: true, activity: activity)
        if previousIssue != issue { journal.record(issue.event, error.localizedDescription) }
        value.recoveryIssue = issue
        nextCountryCheck = Date().addingTimeInterval(HealthTiming.retryDelay(attempt: failures))
    }
    private func lock(_ reason: String, automatic: Bool, activity: FirewallActivity? = nil) {
        if value.mode == .locked && value.recoveryIssue == .networkPolicyViolation { return }
        revision = UUID(); recoveryWanted = automatic; expiryTask?.cancel()
        pendingApproval = nil
        nextCountryCheck = Date().addingTimeInterval(2)
        guard stored.enabled, let pin = stored.pin else { return }
        do {
            guard try withPFMutation({
                if value.mode != .locked { try firewall.setAccess(pin: pin, allowed: false) }
            }) else { return }
            if value.mode != .locked || value.reason != reason { journal.record("locked", reason) }
            value = FirewallStatus(mode: .locked, enabled: true, reason: reason, rulesVerified: true, activity: activity)
        } catch { failed(error) }
    }
    private func failed(_ error: Error) {
        if stored.enabled, let pin = stored.pin,
           (try? withPFMutation({ try firewall.setAccess(pin: pin, allowed: false) })) == false { return }
        value = FirewallStatus(mode: .error, enabled: stored.enabled, reason: error.localizedDescription, rulesVerified: false)
        journal.record("error", error.localizedDescription)
    }
    private func launchRecovery(_ trial: UUID, seconds: TimeInterval) throws {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: FirewallConstants.helperPath)
        process.arguments = ["--recover-after", String(Int(seconds)), "--trial", trial.uuidString]
        process.standardInput = FileHandle.nullDevice
        process.standardOutput = FileHandle.nullDevice
        process.standardError = FileHandle.nullDevice
        try process.run()
        let ready = RootDisk.directory.appendingPathComponent("recovery-\(trial.uuidString).ready")
        for _ in 0..<100 {
            if FileManager.default.fileExists(atPath: ready.path) { return }
            guard process.isRunning else { throw FirewallFailure.command("Процесс восстановления не запустился") }
            Thread.sleep(forTimeInterval: 0.01)
        }
        throw FirewallFailure.command("Восстановление не подтвердило готовность")
    }
}
