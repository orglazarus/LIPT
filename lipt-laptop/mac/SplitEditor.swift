// SPDX-License-Identifier: MPL-2.0
import AppKit
import SwiftUI
import UniformTypeIdentifiers

private final class SplitDraft: ObservableObject {
    @Published var document = SplitDocument()
    @Published var revision: String?
    @Published var message: String?
    @Published var busy = true
    @Published var editing: SplitRule?
    @Published var dirty = false
}

struct SplitEditor: View {
    let palette: Palette
    @Environment(\.dismiss) private var dismiss
    @StateObject private var draft = SplitDraft()
    private var p: Palette { palette }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text(L10n.text("Split tunneling")).font(sans(23).weight(.semibold))
            HStack(spacing: 12) {
                Button { draft.editing = SplitRule(priority: 0, action: .vpn) } label: {
                    Label(L10n.text("New rule"), systemImage: "plus")
                }.buttonStyle(InkButton(ink:p.ink, paper:p.panel, outline:p.outline))
                Button(L10n.text("Russian networks and domains")) { addRussia() }
                    .buttonStyle(.borderless)
                    .help(L10n.text("Route Russian networks and the .ru and .рф domains directly"))
                    .disabled(draft.document.rules.contains { $0.id == "ru-ripe-networks" || $0.id == "ru-dns-zones" })
                Spacer()
            }.disabled(draft.busy || draft.revision == nil)
            HStack {
                Text(L10n.text("Highest priority first")).font(sans(12))
                Spacer()
                Text(L10n.text("Routing action")).font(sans(12)).padding(.trailing, 32)
            }.foregroundStyle(p.secondary)
            ScrollView {
                VStack(alignment: .leading, spacing: 0) {
                    ForEach(Array(draft.document.rules.enumerated()), id: \.element.id) { index, rule in
                        HStack(spacing: 12) {
                            Button { draft.editing = rule } label: {
                                HStack(alignment: .firstTextBaseline, spacing: 12) {
                                    Text(rule.id == "ru-ripe-networks" ? L10n.text("Russian networks") : rule.id == "ru-dns-zones" ? L10n.text("Domains .ru and .рф") : summary(rule))
                                        .font(sans(14).weight(.medium)).lineLimit(2)
                                    Spacer(minLength: 8)
                                    Text(rule.action.title).font(mono(11)).foregroundStyle(p.secondary)
                                }.contentShape(Rectangle())
                            }.buttonStyle(.plain)
                            Menu {
                                Button(L10n.text("Edit")) { draft.editing = rule }
                                Button(L10n.text("Move up")) { draft.document.rules.swapAt(index,index-1); draft.dirty = true }.disabled(index == 0)
                                Button(L10n.text("Move down")) { draft.document.rules.swapAt(index,index+1); draft.dirty = true }.disabled(index+1 == draft.document.rules.count)
                                Button(L10n.text("Delete")) { draft.document.rules.remove(at:index); draft.dirty = true }
                            } label: { Image(systemName: "ellipsis.circle") }
                                .menuStyle(.borderlessButton).menuIndicator(.hidden).fixedSize()
                                .accessibilityLabel(L10n.format("Actions for rule %@", summary(rule)))
                        }.frame(minHeight: 44)
                    }
                    HStack {
                        Text(draft.document.rules.isEmpty ? L10n.text("All traffic") : L10n.text("Other traffic"))
                        Spacer(); Text(draft.document.default.title).font(mono(11)).padding(.trailing, 32)
                    }.foregroundStyle(p.secondary).font(sans(14)).frame(minHeight: 44)
                }
            }.disabled(draft.busy)
            Text(L10n.text("App and domain rules apply to TCP through the system SOCKS proxy. Other traffic uses the VPN, with subnet blocks applied."))
                .font(sans(12)).foregroundStyle(p.secondary).fixedSize(horizontal:false, vertical:true)
            if let message = draft.message { Text(message).font(sans(12)).textSelection(.enabled) }
            HStack {
                Button(draft.dirty ? L10n.text("Discard changes") : L10n.text("Close")) { dismiss() }.buttonStyle(.borderless).keyboardShortcut(.cancelAction)
                Spacer()
                Button(L10n.text("Save")) { Task { await save() } }
                    .buttonStyle(InkButton(ink:p.ink,paper:p.panel,outline:p.outline,solid:true))
                    .disabled(draft.busy || !draft.dirty || draft.revision == nil)
            }
        }.padding(24).frame(width: 526, height: 422).background(p.panel).foregroundStyle(p.ink)
            .sheet(item: $draft.editing) { rule in
                RuleForm(initial: rule, palette: p) { result in
                    if let i = draft.document.rules.firstIndex(where: { $0.id == result.id }) { draft.document.rules[i] = result }
                    else { draft.document.rules.append(result) }
                    draft.dirty = true
                }
            }
            .task {
                do {
                    let snapshot = try await SplitFiles.snapshot()
                    draft.revision = snapshot.revision; draft.document = snapshot.policy
                    draft.document.rules.sort { $0.priority < $1.priority }
                } catch { draft.message = error.localizedDescription }
                draft.busy = false
            }
    }
    private func summary(_ rule: SplitRule) -> String {
        [rule.apps.map { $0.count == 1 ? $0[0] : L10n.format("Apps · %@", String($0.count)) },
         rule.domains.map { $0.count == 1 ? $0[0] : L10n.format("Domains · %@", String($0.count)) },
         rule.subnets.map { $0.count == 1 ? $0[0] : L10n.format("Subnets · %@", String($0.count)) }].compactMap { $0 }.joined(separator: " + ")
    }
    private func addRussia() {
        do {
            guard let file=Bundle.main.url(forResource:"RU",withExtension:"zone") else { throw SplitFiles.error(L10n.text("The RIPE NCC list is missing from this installation.")) }
            let nets=try SplitFiles.list(file,domains:false)
            let ids=["ru-ripe-networks","ru-dns-zones"]
            guard !draft.document.rules.contains(where:{ ids.contains($0.id) }) else { throw SplitFiles.error(L10n.text("The Russian routing rules are already in the list.")) }
            draft.document.rules.append(SplitRule(id:ids[0], priority:0, action:.direct, subnets:nets))
            draft.document.rules.append(SplitRule(id:ids[1], priority:0, action:.direct, domains:["*.ru","*.xn--p1ai"]))
            draft.dirty=true; draft.message=nil
        } catch { draft.message=error.localizedDescription }
    }
    private func save() async {
        guard let revision = draft.revision else { return }
        draft.busy = true; defer { draft.busy = false }
        do {
            for i in draft.document.rules.indices { draft.document.rules[i].priority = UInt32(i+1) }
            draft.document.version = draft.document.rules.contains { $0.apps != nil || $0.domains != nil || $0.action == .direct } ? 2 : 1
            try await SplitFiles.save(draft.document, revision: revision)
            dismiss()
        } catch { draft.message = error.localizedDescription }
    }
}
private final class RuleDraft: ObservableObject {
    @Published var rule: SplitRule
    @Published var domain = ""
    @Published var subnet = ""
    @Published var message: String?
    @Published var checking = false
    init(rule: SplitRule) { self.rule = rule }
}
private struct RuleForm: View {
    let initial: SplitRule
    let palette: Palette
    let changed: (SplitRule) -> Void
    @Environment(\.dismiss) private var dismiss
    @StateObject private var draft: RuleDraft
    init(initial: SplitRule, palette: Palette, changed: @escaping (SplitRule) -> Void) {
        self.initial=initial;self.palette=palette;self.changed=changed;_draft=StateObject(wrappedValue: RuleDraft(rule:initial))
    }
    var body: some View {
        VStack(alignment: .leading,spacing: 14) {
            Text(L10n.text("Routing rule")).font(sans(23).weight(.semibold))
            InkChoices(title: L10n.text("Action"),values: SplitAction.allCases,selection: $draft.rule.action,text: { $0.title },palette: palette)
            Text(L10n.text("All specified conditions must match."))
                .font(sans(12)).foregroundStyle(palette.secondary)
            HStack { Text(L10n.text("Application"));Spacer();Button(L10n.text("Choose .app…")) { choose(.applicationBundle) { draft.rule.apps = [try SplitFiles.appIdentity($0)] } } }
            selector(draft.rule.apps) { draft.rule.apps = nil }
            HStack { Text(L10n.text("Domains"));Spacer();Button(L10n.text("Import list…")) { load(true) } }
            TextField(L10n.text("Domain or *.example.ru"),text: $draft.domain).textFieldStyle(RuleFieldStyle(palette: palette))
            selector(draft.rule.domains) { draft.rule.domains=nil }
            HStack { Text(L10n.text("Subnets"));Spacer();Button(L10n.text("Import GeoIP…")) { load(false) } }
            TextField(L10n.text("IPv4 or IPv6 in CIDR notation"),text: $draft.subnet).textFieldStyle(RuleFieldStyle(palette: palette))
            selector(draft.rule.subnets) { draft.rule.subnets=nil }
            if let message = draft.message { Text(message).font(sans(12)).textSelection(.enabled) }
            HStack {
                Button(L10n.text("Cancel")) { dismiss() }.keyboardShortcut(.cancelAction)
                Spacer()
                Button(L10n.text("Done")) { Task { await finishRule() } }
                    .buttonStyle(InkButton(ink:palette.ink,paper:palette.panel,outline:palette.outline,solid:true))
                    .disabled(draft.checking)

            }
        }.buttonStyle(.borderless).padding(24).frame(width: 480).background(palette.panel).foregroundStyle(palette.ink)
    }
    private func finishRule() async {
        var rule = draft.rule
        let domain = draft.domain.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let subnet = draft.subnet.trimmingCharacters(in: .whitespacesAndNewlines)
        if !domain.isEmpty { rule.domains = (rule.domains ?? []) + [domain] }
        if !subnet.isEmpty { rule.subnets = (rule.subnets ?? []) + [subnet] }
        guard rule.apps != nil || rule.domains != nil || rule.subnets != nil else {
            draft.message = L10n.text("Choose an app, a domain or a subnet."); return
        }
        draft.checking = true
        defer { draft.checking = false }
        do {
            try await SplitFiles.validate(rule)
            changed(rule); dismiss()
        } catch { draft.message = error.localizedDescription }
    }
    @ViewBuilder private func selector(_ values:[String]?,clear:@escaping ()->Void)->some View {
        if let values {
            HStack {
                Text(values.count==1 ? values[0] : L10n.format("Entries · %@", String(values.count))).font(mono(11)).lineLimit(2)
                Spacer();Button(L10n.text("Remove"),action:clear).buttonStyle(.borderless)
            }
        }
    }
    private func choose(_ type:UTType?,accept:(URL)throws->Void){
        let panel=NSOpenPanel()
        if let type { panel.allowedContentTypes=[type] }
        panel.canChooseDirectories=false
        if panel.runModal() == .OK, let url=panel.url {
            do { try accept(url);draft.message=nil } catch { draft.message=error.localizedDescription }
        }
    }
    private func load(_ domains:Bool){
        choose(nil) { url in
            let values=try SplitFiles.list(url,domains:domains)
            if domains {draft.rule.domains=values} else {draft.rule.subnets=values}
        }
    }
}

private struct RuleFieldStyle: TextFieldStyle {
    let palette: Palette
    func _body(configuration: TextField<Self._Label>) -> some View {
        configuration.textFieldStyle(.plain).font(mono(12))
            .padding(.horizontal, 12).frame(height: 36)
            .background(palette.field, in: RoundedRectangle(cornerRadius: 8))
            .overlay(RoundedRectangle(cornerRadius: 8).strokeBorder(palette.line))
    }
}
