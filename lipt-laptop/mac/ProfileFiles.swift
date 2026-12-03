// SPDX-License-Identifier: MPL-2.0
import AppKit
import Foundation
import UniformTypeIdentifiers

struct RouteSummary: Decodable, Sendable {
    let generation: UInt64
    let expires: TimeInterval
    let routes: [String]
    let chains: [String]
    let format: Int
    let client_abi: Int
}

enum ProfileFiles {
    static let type = UTType(filenameExtension: "liptprofile") ?? .data

    // Only the signed public envelope and its summary return to the GUI.
    // The protected runtime reads its own device enrollment from Keychain.
    static func run(_ args: [String]) async throws -> Data {
        try await Task.detached {
            try RuntimeFiles.verify()
            let out=Pipe(), diag=Pipe()
            let core=Process()
            core.executableURL=RuntimeFiles.installed.appendingPathComponent("lipt")
            core.arguments=["managed","profile"]+args
            core.standardInput=FileHandle.nullDevice
            core.standardOutput=out
            core.standardError=diag
            try core.run()
            let errors = Task.detached { diag.fileHandleForReading.readDataToEndOfFile() }
            let data = out.fileHandleForReading.readDataToEndOfFile()
            let diagnostic = String(decoding: await errors.value, as: UTF8.self)
            core.waitUntilExit()
            guard core.terminationStatus == 0 else {
                if diagnostic.contains("incompatible") { throw failure(L10n.text("This profile requires a different core version. Update the client or request a compatible profile.")) }
                if diagnostic.contains("expired") { throw failure(L10n.text("The profile has expired.")) }
                if diagnostic.contains("signature rejected") { throw failure(L10n.text("Could not verify the profile signature.")) }
                if ["rollback", "older profile", "conflict", "advanced concurrently"].contains(where: diagnostic.contains) {
                    throw failure(L10n.text("This profile is older than or conflicts with the installed profile."))
                }
                if diagnostic.contains("outside enrolled") { throw failure(L10n.text("The network configuration on this Mac does not support this address.")) }
                throw failure(L10n.text("Could not verify or save the profile file."))
            }
            return data
        }.value
    }

    private static func failure(_ message: String) -> NSError {
        NSError(domain: "LIPT.Profile", code: 1, userInfo: [NSLocalizedDescriptionKey: message])
    }
}

@MainActor extension SessionModel {
    func readRoutes(_ args: [String] = ["show"]) async {
        guard !profileBusy else { return }
        profileBusy = true
        defer { profileBusy = false }
        do {
            let data = try await ProfileFiles.run(args)
            let summary = try JSONDecoder().decode(RouteSummary.self, from: data)
            profile = summary
            profileMessage = args.first == "import" ? L10n.format("Profile accepted. Generation %@.", String(summary.generation)) : nil
        } catch { profileMessage = error.localizedDescription }
    }
    func importRoutes() {
        guard phase == .off, !profileBusy else { return }
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [ProfileFiles.type]
        panel.canChooseDirectories = false
        guard panel.runModal() == .OK, let file = panel.url else { return }
        Task { await readRoutes(["import", file.path]) }
    }
    func exportRoutes() {
        guard !profileBusy else { return }
        let panel = NSSavePanel()
        panel.allowedContentTypes = [ProfileFiles.type]
        panel.nameFieldStringValue = L10n.text("Routes.liptprofile")
        guard panel.runModal() == .OK, let file = panel.url else { return }
        profileBusy = true
        Task {
            defer { profileBusy = false }
            do {
                let data = try await ProfileFiles.run(["export"])
                try data.write(to: file, options: .atomic)
                profileMessage = L10n.text("Signed profile saved.")
            } catch { profileMessage = error.localizedDescription }
        }
    }
}
