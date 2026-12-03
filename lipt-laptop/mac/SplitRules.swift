// SPDX-License-Identifier: MPL-2.0
import AppKit
import Foundation
import Security
import UniformTypeIdentifiers

enum SplitAction: String, Codable, CaseIterable {
    case vpn, direct, block
    var title: String {
        switch self { case .vpn: L10n.text("Use VPN"); case .direct: L10n.text("Direct"); case .block: L10n.text("Block") }
    }
}

struct SplitRule: Codable, Identifiable {
    var id = UUID().uuidString
    var priority: UInt32
    var action: SplitAction
    var apps: [String]?
    var domains: [String]?
    var subnets: [String]?
}
struct SplitDocument: Codable {
    var version = 1
    var `default`: SplitAction = .vpn
    var rules: [SplitRule] = []
}
struct SplitSnapshot: Decodable {
    let revision: String
    let policy: SplitDocument
}

enum SplitFiles {
    static func error(_ message: String) -> NSError {
        NSError(domain: "LIPT.Split", code: 1, userInfo: [NSLocalizedDescriptionKey: message])
    }
    static func run(_ args: [String]) async throws -> Data {
        try await Task.detached {
            guard let exe = Bundle.main.url(forResource: "lipt", withExtension: nil) else {
                throw error(L10n.text("The client bundle is missing the core."))
            }
            let proc = Process(), out = Pipe(), err = Pipe()
            proc.executableURL = exe
            proc.arguments = ["policy"] + args
            proc.standardInput = FileHandle.nullDevice
            proc.standardOutput = out
            proc.standardError = err
            try proc.run()
            let diagnostic = Task.detached { err.fileHandleForReading.readDataToEndOfFile() }
            let data = out.fileHandleForReading.readDataToEndOfFile()
            let message = String(decoding: await diagnostic.value, as: UTF8.self)
            proc.waitUntilExit()
            guard proc.terminationStatus == 0 else {
                if message.contains("concurrently") { throw error(L10n.text("The rules have changed. Close and reopen the editor.")) }
                if message.contains("CIDR") || message.contains("prefix") { throw error(L10n.text("Check the subnet address and prefix length.")) }
                if message.contains("DNS name") { throw error(L10n.text("Check the domain name. Use Punycode for Cyrillic characters.")) }
                throw error(L10n.format("The core rejected the changes. %@", String(message.trimmingCharacters(in: .whitespacesAndNewlines).prefix(180))))
            }
            return data
        }.value
    }
    static func snapshot() async throws -> SplitSnapshot {
        try JSONDecoder().decode(SplitSnapshot.self, from: await run(["show"]))
    }
    static func save(_ policy: SplitDocument, revision: String) async throws {
        try await withDocument(policy) { url in _ = try await run(["replace", url.path, revision]) }
    }
    static func validate(_ rule: SplitRule) async throws {
        try await withDocument(SplitDocument(version: 2, rules: [rule])) { url in _ = try await run(["check", url.path]) }
    }
    private static func withDocument(_ policy: SplitDocument, use: (URL) async throws -> Void) async throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        defer { do { try FileManager.default.removeItem(at: dir) } catch { NSLog("LIPT: temporary policy cleanup failed") } }
        let url = dir.appendingPathComponent("policy.json")
        try JSONEncoder().encode(policy).write(to: url, options: .atomic)
        try await use(url)
    }
    static func list(_ url: URL, domains: Bool) throws -> [String] {
        let info = try url.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey])
        guard info.isRegularFile == true, let size = info.fileSize, size <= 8 * 1024 * 1024 else {
            throw error(L10n.text("Choose a text file of up to 8 MiB."))
        }
        let handle = try FileHandle(forReadingFrom: url)
        defer { do { try handle.close() } catch { NSLog("LIPT: list close failed") } }
        let data = try handle.read(upToCount: 8 * 1024 * 1024 + 1) ?? Data()
        guard data.count <= 8 * 1024 * 1024, let body = String(data: data, encoding: .utf8) else {
            throw error(L10n.text("Use a UTF-8 list with one entry per line."))
        }
        var values = Set<String>()
        for (i, row) in body.components(separatedBy: .newlines).enumerated() {
            var value = String(row.prefix { $0 != "#" }).trimmingCharacters(in: .whitespaces)
            if value.isEmpty { continue }
            if domains {
                value = value.lowercased()
                if value.hasPrefix("full:") { value = String(value.dropFirst(5)) }
                else if value.hasPrefix("domain:") { value = "*." + value.dropFirst(7) }
                else if !value.hasPrefix("*.") { value = "*." + value }
                let base = value.hasPrefix("*.") ? String(value.dropFirst(2)) : value
                guard !base.isEmpty, base.utf8.count <= 253,
                      base.components(separatedBy: ".").allSatisfy({ label in
                          !label.isEmpty && label.utf8.count <= 63 && label.first != "-" && label.last != "-" &&
                          label.utf8.allSatisfy { (97...122).contains($0) || (48...57).contains($0) || $0 == 45 }
                      }) else { throw error(L10n.format("Invalid domain on line %@.", String(i + 1))) }
            } else {
                let parts = value.split(separator: "/", omittingEmptySubsequences: false)
                var v4 = in_addr(), v6 = in6_addr()
                guard parts.count == 2, let bits = UInt8(parts[1]),
                      (inet_pton(AF_INET, String(parts[0]), &v4) == 1 && bits <= 32) ||
                      (inet_pton(AF_INET6, String(parts[0]), &v6) == 1 && bits <= 128) else {
                    throw error(L10n.format("Invalid subnet on line %@. Use CIDR notation.", String(i + 1)))
                }
            }
            values.insert(value)
        }
        guard !values.isEmpty else { throw error(L10n.text("The file has no entries.")) }
        return values.sorted()
    }
    static func appIdentity(_ url: URL) throws -> String {
        var code: SecStaticCode?, req: SecRequirement?, info: CFDictionary?
        guard SecStaticCodeCreateWithPath(url as CFURL, [], &code) == errSecSuccess, let code,
              SecRequirementCreateWithString("anchor apple generic" as CFString, [], &req) == errSecSuccess,
              SecStaticCodeCheckValidity(code, [], req) == errSecSuccess,
              SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess,
              let meta = info as? [String: Any], let name = meta[kSecCodeInfoIdentifier as String] as? String else {
            throw error(L10n.text("Could not verify the application signature."))
        }
        if let team = meta[kSecCodeInfoTeamIdentifier as String] as? String { return team + ":" + name }
        guard SecRequirementCreateWithString("anchor apple" as CFString, [], &req) == errSecSuccess,
              SecStaticCodeCheckValidity(code, [], req) == errSecSuccess else { throw error(L10n.text("Could not verify the publisher.")) }
        return name
    }
}
