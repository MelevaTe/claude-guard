import Foundation

enum CountryCatalog {
    static let defaultCode = "DE"
    static let locale = Locale(identifier: "ru_RU")
    static let codes = Set(Locale.Region.isoRegions.map(\.identifier).filter { code in
        code.utf8.count == 2 && code.utf8.allSatisfy { (65...90).contains($0) } && code != "ZZ"
    })

    static func name(_ code: String) -> String {
        locale.localizedString(forRegionCode: code) ?? code
    }

    static func flag(_ code: String) -> String {
        guard codes.contains(code) else { return "🌐" }
        return code.utf8.compactMap { UnicodeScalar(Int($0) - 65 + 0x1F1E6).map(String.init) }.joined()
    }

    static func suggestion(from label: String) -> String? {
        let flags = Set(label.compactMap { character -> String? in
            let scalars = character.unicodeScalars.map(\.value)
            guard scalars.count == 2, scalars.allSatisfy({ (0x1F1E6...0x1F1FF).contains($0) }) else { return nil }
            let code = String(decoding: scalars.map { UInt8($0 - 0x1F1E6 + 65) }, as: UTF8.self)
            return codes.contains(code) ? code : nil
        })
        if !flags.isEmpty { return flags.count == 1 ? flags.first : nil }
        let title = label.trimmingCharacters(in: .whitespacesAndNewlines)
        let english = Locale(identifier: "en_US")
        return codes.first {
            name($0).compare(title, options: [.caseInsensitive, .diacriticInsensitive]) == .orderedSame
                || english.localizedString(forRegionCode: $0)?.compare(title, options: [.caseInsensitive, .diacriticInsensitive]) == .orderedSame
        }
    }
}
