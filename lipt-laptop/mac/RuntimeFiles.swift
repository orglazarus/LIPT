// SPDX-License-Identifier: MPL-2.0
import Foundation

enum RuntimeFiles {
    static let installed = URL(fileURLWithPath: "/Library/Application Support/LIPT/Runtime", isDirectory: true)
    static let tools = ["lipt", "lipt-session", "lipt-network"]

    static func verify(bundled: URL? = Bundle.main.resourceURL, installed: URL = installed) throws {
        let files = FileManager.default
        for tool in tools {
            let actual = installed.appendingPathComponent(tool)
            guard let reference = bundled?.appendingPathComponent(tool),
                  files.isExecutableFile(atPath: actual.path),
                  (try? actual.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile) == true,
                  files.contentsEqual(atPath: reference.path, andPath: actual.path) else {
                let message = L10n.format("Install LIPT-Runtime.pkg from this release and try again. Component %@ needs an update.", tool)
                throw NSError(domain: "LIPT.Runtime", code: 1, userInfo: [NSLocalizedDescriptionKey: message])
            }
        }
    }
}
