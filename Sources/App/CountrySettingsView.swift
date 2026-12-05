import SwiftUI

struct CountrySettingsView: View {
    let controller: GuardController
    let close: () -> Void
    @State private var selection: String
    @State private var query = ""
    @State private var saving = false
    @State private var error: String?
    @FocusState private var searchFocused: Bool
    private let suggestion: String?
    private static let countries = CountryCatalog.codes.sorted {
        CountryCatalog.name($0).localizedCompare(CountryCatalog.name($1)) == .orderedAscending
    }

    init(controller: GuardController, close: @escaping () -> Void) {
        self.controller = controller
        self.close = close
        _selection = State(initialValue: controller.selectedCountry)
        suggestion = controller.suggestedHappCountry()
    }

    private var filtered: [String] {
        let search = query.trimmingCharacters(in: .whitespacesAndNewlines)
        let current = controller.selectedCountry
        if search.isEmpty { return [current] + Self.countries.filter { $0 != current } }
        return Self.countries.filter {
            $0.localizedCaseInsensitiveContains(search) || CountryCatalog.name($0).localizedStandardContains(search)
        }
    }

    private var listSelection: Binding<String?> {
        Binding(get: { selection }, set: { if let code = $0 { selection = code } })
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 13) {
            Text("Страна выхода").font(.title3.bold())
            Text("Выберите страну, которую Claude Guard должен подтвердить. Сервер выбирается в HAPP.")
                .font(.callout)
                .foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)

            if let suggestion, suggestion != selection {
                Button("По названию сервера HAPP · \(CountryCatalog.flag(suggestion)) \(CountryCatalog.name(suggestion))") {
                    selection = suggestion
                    query = ""
                }
                .controlSize(.small)
                .help("Предложение по названию сервера. Страна проверяется по выходному IP.")
            }

            TextField("Найти по названию или коду", text: $query)
                .textFieldStyle(.roundedBorder)
                .focused($searchFocused)
            Group {
                if filtered.isEmpty {
                    Text("Страна не найдена")
                        .foregroundStyle(.secondary)
                        .padding(8)
                        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
                } else {
                    List(filtered, id: \.self, selection: listSelection) { code in
                        HStack {
                            Text(CountryCatalog.flag(code)).accessibilityHidden(true)
                            Text(CountryCatalog.name(code))
                            Spacer()
                            if code == selection { Image(systemName: "checkmark").accessibilityHidden(true) }
                            Text(code).monospaced().foregroundStyle(.secondary)
                        }
                        .padding(.vertical, 3)
                        .tag(code)
                    }
                    .listStyle(.plain)
                    .accessibilityLabel("Список стран")
                }
            }
            .frame(height: 164)

            if let error { Text(error).font(.footnote).foregroundStyle(.red) }
            HStack {
                Spacer()
                Button("Отмена", action: close)
                    .keyboardShortcut(.cancelAction)
                    .disabled(saving)
                Button(saving ? "Сохраняем…" : "Сохранить") { save() }
                    .keyboardShortcut(.defaultAction)
                    .disabled(saving || selection == controller.selectedCountry)
            }
        }
        .padding(22)
        .frame(width: 350)
        .defaultFocus($searchFocused, true)
    }

    private func save() {
        let selected = selection
        saving = true
        error = nil
        Task { @MainActor in
            defer { saving = false }
            do {
                try await controller.changeCountry(selected)
                close()
            } catch {
                self.error = error.localizedDescription
            }
        }
    }
}
