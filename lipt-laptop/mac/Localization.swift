// SPDX-License-Identifier: MPL-2.0
import Foundation

enum L10n {
    static func text(_ key: String) -> String {
        Bundle.main.localizedString(forKey: key, value: nil, table: nil)
    }

    static func format(_ key: String, _ arguments: CVarArg...) -> String {
        String(format: text(key), locale: Locale.current, arguments: arguments)
    }

    static let usesArabicScript = Bundle.main.preferredLocalizations.first == "ar"
}
