import SwiftUI

private extension Color {
    static let claudeClay = Color(nsColor: GuardArtwork.clay)
}

struct GuardView: View {
    @ObservedObject var controller: GuardController
    let showDialog: (GuardDialog) -> Void
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.colorSchemeContrast) private var contrast
    private var isChecking: Bool {
        controller.state == .loading || controller.state == .checking || controller.activity == .checkingCountry
    }

    @ViewBuilder private var statusLine: some View {
        Group {
            if controller.hasConfirmedExit, controller.activity == nil, controller.recoveryIssue == nil,
               let checkedAt = controller.lastCheck {
                TimelineView(.periodic(from: .now, by: 1)) { timeline in
                    let seconds = max(0, Int(timeline.date.timeIntervalSince(checkedAt)))
                    Text("Выход подтверждён · \(seconds) с назад")
                        .monospacedDigit()
                        .accessibilityLabel("Выход подтверждён")
                        .accessibilityValue("Последняя проверка в \(checkedAt.formatted(date: .omitted, time: .shortened))")
                }
            } else {
                Text(controller.statusText)
            }
        }
        .font(.system(size: 12.5))
        .foregroundStyle(contrast == .increased ? .primary : .secondary)
        .fixedSize(horizontal: false, vertical: true)
        .multilineTextAlignment(.center)
        .frame(minHeight: 18)
        .help(controller.detail)
    }

    var body: some View {
        VStack(spacing: 0) {
            HStack {
                Text("Claude Guard")
                    .font(.system(size: 13, weight: .medium))
                    .foregroundStyle(.secondary)
                Spacer()
                options
            }
            .padding(.bottom, 18)

            GuardEmblem(state: controller.state, checking: isChecking, attention: controller.requiresAttention)
                .padding(.bottom, 16)

            VStack(spacing: 9) {
                Text(controller.title)
                    .font(.system(size: 22, weight: .semibold, design: .rounded))
                    .tracking(-0.5)
                    .multilineTextAlignment(.center)
                    .accessibilityAddTraits(.isHeader)
                statusLine
                if controller.showsHappApproval {
                    Button("Подтвердить сервер HAPP…") { controller.approveHappServer() }
                        .buttonStyle(.bordered)
                        .disabled(!controller.canApproveHappServer)
                }
                if controller.helperNeedsUpdate && !controller.needsServerApproval {
                    Label("Служба устарела · обновите её в меню", systemImage: "arrow.clockwise")
                        .font(.system(size: 11, weight: .medium))
                        .foregroundStyle(.secondary)
                }
            }
            .frame(maxWidth: .infinity)
            .padding(.bottom, 20)

            action

            if let deadline = controller.trialDeadline {
                trialCountdown(deadline: deadline)
                    .padding(.top, 9)
            }

            if let notice = controller.notice {
                Text(notice)
                    .font(.system(size: 11))
                    .foregroundStyle(.secondary)
                    .padding(.top, 12)
                    .accessibilityAddTraits(.updatesFrequently)
            }

            HStack(spacing: 6) {
                countryPicker
                Spacer()
                Text("Весь Mac")
            }
            .font(.system(size: 11, weight: .medium))
            .foregroundStyle(.secondary)
            .padding(.top, 20)
        }
        .padding(.horizontal, 26)
        .padding(.top, 22)
        .padding(.bottom, 22)
        .frame(width: 350)
        .fixedSize(horizontal: false, vertical: true)
        .animation(reduceMotion ? nil : .easeInOut(duration: 0.22), value: controller.state)
    }

    private var countryPicker: some View {
        Button {
            showDialog(.country)
        } label: {
            HStack(spacing: 5) {
                Text(controller.hasConfirmedExit ? "Выход" : "Выбрана страна")
                    .foregroundStyle(.secondary)
                Text(CountryCatalog.flag(controller.selectedCountry)).accessibilityHidden(true)
                Text(CountryCatalog.name(controller.selectedCountry))
                    .lineLimit(1)
                Image(systemName: "chevron.right").imageScale(.small)
                    .accessibilityHidden(true)
            }
            .frame(minHeight: 24)
            .contentShape(Rectangle())
        }
        .buttonStyle(.borderless)
        .accessibilityLabel("Выбор страны. \(controller.countryAccessibilityValue)")
        .help(controller.countryAccessibilityValue)
        .disabled(!controller.canSelectCountry)
    }

    private var options: some View {
        Menu {
            Toggle("Уведомления о защите", isOn: Binding(
                get: { controller.notificationsEnabled },
                set: { controller.setNotifications($0) }
            ))
            .disabled(controller.changingNotifications || controller.preview)
            Divider()
            if controller.helperNeedsUpdate {
                Button("Обновить фоновую службу…") { controller.updateHelper() }
                    .disabled(controller.busy || controller.trialDeadline != nil)
                Divider()
            }
            Button("Пробный режим · 45 секунд…") { controller.startTrial() }
                .disabled(!controller.canChangeProtection || controller.protectionEnabled)
            if let summary = controller.lastTrialSummary {
                Button("Итог последней пробы…") { showDialog(.trialSummary(summary)) }
            }
            if controller.installed {
                if controller.needsServerApproval {
                    Button("Подтвердить сервер HAPP…") { controller.approveHappServer() }
                        .disabled(!controller.canApproveHappServer)
                }
                Button("Проверить защиту…") { controller.checkNetwork() }
                    .disabled(controller.checkingNetwork || controller.busy)
                Button("Последние события…") { showDialog(.events) }
                Button("Скопировать диагностику") { controller.copyDiagnostics() }
                Divider()
                Button("Удалить службу…") { controller.remove() }
                Divider()
            }
            Button("Выбор страны…") { showDialog(.country) }
                .disabled(!controller.canSelectCountry)
            Button("Проверить обновления…") { showDialog(.updates) }
                .disabled(controller.preview)
            Button("Настройки macOS") {
                NSWorkspace.shared.open(URL(fileURLWithPath: "/System/Applications/System Settings.app"))
            }
            Button("Выйти") { NSApp.terminate(nil) }
        } label: {
            Label("Меню Claude Guard", systemImage: "ellipsis")
                .labelStyle(.iconOnly)
                .font(.system(size: 15, weight: .medium))
                .foregroundStyle(.secondary)
                .frame(width: 24, height: 22)
        }
        .menuStyle(.borderlessButton)
        .menuIndicator(.hidden)
        .fixedSize()
        .accessibilityLabel("Меню Claude Guard")
    }

    private func trialCountdown(deadline: Date) -> some View {
        TimelineView(.periodic(from: .now, by: 1)) { timeline in
            let remaining = max(0, deadline.timeIntervalSince(timeline.date))
            let fraction = min(1, remaining / GuardConstants.trialDuration)
            HStack(spacing: 9) {
                GeometryReader { area in
                    Capsule().fill(.primary.opacity(0.10))
                        .overlay(alignment: .leading) {
                            Capsule().fill(Color.claudeClay)
                                .frame(width: area.size.width * fraction)
                        }
                }
                .frame(height: 3)
                Text("\(Int(ceil(remaining))) с")
                    .font(.system(size: 10, weight: .medium).monospacedDigit())
                    .foregroundStyle(.secondary)
            }
            .accessibilityElement(children: .ignore)
            .accessibilityLabel("Пробный режим")
            .accessibilityValue(remaining > 0 ? "Осталось \(Int(ceil(remaining))) с" : "Завершается")
        }
    }

    private var actionLabel: some View {
        HStack(spacing: 8) {
            if controller.busy { ProgressView().controlSize(.small) }
            Text(controller.buttonTitle).font(.system(size: 13, weight: .semibold))
        }
        .frame(maxWidth: .infinity)
        .frame(height: 34)
    }

    @ViewBuilder private var action: some View {
        if #available(macOS 26.0, *) {
            if controller.protectionEnabled {
                Button { controller.toggle() } label: { actionLabel }
                    .buttonStyle(.glass)
                    .controlSize(.large)
                    .disabled(!controller.canChangeProtection)
            } else {
                Button { controller.toggle() } label: { actionLabel }
                    .buttonStyle(.glassProminent)
                    .tint(.claudeClay)
                    .controlSize(.large)
                    .disabled(!controller.canChangeProtection)
            }
        } else {
            Button { controller.toggle() } label: { actionLabel }
                .buttonStyle(.borderedProminent)
                .tint(.claudeClay)
                .controlSize(.large)
                .disabled(!controller.canChangeProtection)
        }
    }
}


enum GuardDialog {
    case country
    case events
    case updates
    case trialSummary(GuardTrialSummary)
    case network([NetworkCheck])
    case confirmation(title: String, message: String, button: String, role: ButtonRole?, action: () -> Void)

    var dismissesOnEscape: Bool {
        switch self {
        case .events, .network: return true
        case .country, .updates, .trialSummary, .confirmation: return false
        }
    }

    var title: String {
        switch self {
        case .country: return "Выбор страны"
        case .events: return "Последние события"
        case .updates: return "Обновления Claude Guard"
        case .trialSummary: return "Итог последней пробы"
        case .network: return "Проверка защиты"
        case let .confirmation(title, _, _, _, _): return title
        }
    }

    @ViewBuilder
    func content(controller: GuardController, close: @escaping () -> Void) -> some View {
        switch self {
        case .country:
            CountrySettingsView(controller: controller, close: close)
        case .events:
            RecentGuardEvents(controller: controller, close: close)
        case .updates:
            ReleaseCheckView(close: close)
        case let .trialSummary(summary):
            TrialSummaryView(summary: summary, close: close)
        case let .network(checks):
            VStack(alignment: .leading, spacing: 12) {
                ForEach(checks.indices, id: \.self) { index in
                    Text("\(checks[index].title) — \(checks[index].result)")
                        .fixedSize(horizontal: false, vertical: true)
                }
                HStack {
                    Spacer()
                    Button("Готово", action: close)
                        .keyboardShortcut(.defaultAction)
                }
            }
            .padding(22)
            .frame(width: 350)
        case let .confirmation(title, message, button, role, action):
            VStack(alignment: .leading, spacing: 14) {
                Text(title).font(.headline)
                Text(message).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
                HStack {
                    Spacer()
                    Button("Отмена", action: close)
                        .keyboardShortcut(.cancelAction)
                    Button(button, role: role) {
                        close()
                        action()
                    }
                }
            }
            .padding(22)
            .frame(width: 350)
        }
    }
}

private struct TrialSummaryView: View {
    let summary: GuardTrialSummary
    let close: () -> Void
    @State private var copyResult: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(summary.exportText)
                .textSelection(.enabled)
                .fixedSize(horizontal: false, vertical: true)
            HStack {
                Button("Скопировать итог") {
                    let clipboard = NSPasteboard.general
                    clipboard.clearContents()
                    copyResult = clipboard.setString(summary.exportText, forType: .string)
                        ? "Итог скопирован" : "Не удалось скопировать итог"
                }
                Spacer()
                Button("Закрыть", action: close)
                    .keyboardShortcut(.cancelAction)
            }
            if let copyResult {
                Text(copyResult).font(.caption).foregroundStyle(.secondary)
                    .accessibilityAddTraits(.updatesFrequently)
            }
        }
        .padding(22)
        .frame(width: 350)
    }
}

private struct ReleaseCheckView: View {
    let close: () -> Void
    @State private var result: ReleaseCheck?
    @State private var failed = false
    private let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? ""

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Установлена версия \(version)").font(.headline)
            if failed {
                Text("Не удалось проверить обновления. Попробуйте позже.")
            } else {
                switch result {
                case .none:
                    ProgressView("Проверяем релизы GitHub…").controlSize(.small)
                case .noRelease:
                    Text("В GitHub пока нет опубликованных релизов.")
                case .upToDate:
                    Text("Установлена актуальная версия.")
                case let .update(version, url):
                    Text("Доступна версия \(version).")
                    Link("Открыть релиз на GitHub", destination: url)
                }
            }
            HStack {
                Spacer()
                Button("Закрыть", action: close)
                    .keyboardShortcut(.cancelAction)
            }
        }
        .padding(22)
        .frame(width: 350)
        .task {
            do {
                result = try await ReleaseCheck.latest(installedVersion: version)
            } catch {
                if !Task.isCancelled { failed = true }
            }
        }
    }
}

private struct RecentGuardEvents: View {
    @ObservedObject var controller: GuardController
    let close: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 15) {
            ScrollView {
                VStack(alignment: .leading, spacing: 12) {
                    if controller.recentIncidents.isEmpty {
                        Text("Событий пока нет").foregroundStyle(.secondary)
                    }
                    ForEach(controller.recentIncidents) { incident in
                        VStack(alignment: .leading, spacing: 5) {
                            HStack(alignment: .firstTextBaseline) {
                                Text(incident.title).fontWeight(.medium)
                                Spacer()
                                Text(incident.date.formatted(date: .omitted, time: .shortened))
                                    .monospacedDigit()
                                    .foregroundStyle(.secondary)
                            }
                            if let summary = incident.summary {
                                Text(incident.duration.map { "\(summary) · \($0) с" } ?? summary)
                                    .foregroundStyle(.secondary)
                            }
                            if incident.events.count > 1 {
                                DisclosureGroup("Подробности") {
                                    ForEach(Array(incident.events.enumerated()), id: \.offset) { _, event in
                                        Text("\(event.date.formatted(date: .omitted, time: .standard)) · \(event.message)")
                                            .foregroundStyle(.secondary)
                                            .frame(maxWidth: .infinity, alignment: .leading)
                                    }
                                    .padding(.top, 3)
                                }
                                .font(.caption)
                            }
                        }
                        Divider()
                    }
                }
                .font(.callout)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .frame(height: 290)
            HStack {
                Spacer()
                Button("Готово", action: close)
                    .keyboardShortcut(.defaultAction)
            }
        }
        .padding(22)
        .frame(width: 350)
    }
}
