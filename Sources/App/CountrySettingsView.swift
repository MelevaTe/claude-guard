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
        if search.isEmpty { return [selection] + Self.countries.filter { $0 != selection } }
        return Self.countries.filter {
            $0.localizedCaseInsensitiveContains(search) || CountryCatalog.name($0).localizedStandardContains(search)
        }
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
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 2) {
                    if filtered.isEmpty {
                        Text("Страна не найдена")
                            .foregroundStyle(.secondary)
                            .padding(8)
                    }
                    ForEach(filtered, id: \.self) { code in
                        Button {
                            selection = code
                        } label: {
                            HStack {
                                Text(CountryCatalog.flag(code)).accessibilityHidden(true)
                                Text(CountryCatalog.name(code))
                                Spacer()
                                if code == selection { Image(systemName: "checkmark").accessibilityHidden(true) }
                                Text(code).monospaced().foregroundStyle(.secondary)
                            }
                            .padding(.horizontal, 8)
                            .padding(.vertical, 6)
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .background(code == selection ? Color.accentColor.opacity(0.13) : Color.clear,
                                    in: RoundedRectangle(cornerRadius: 6))
                        .accessibilityAddTraits(code == selection ? .isSelected : [])
                    }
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
