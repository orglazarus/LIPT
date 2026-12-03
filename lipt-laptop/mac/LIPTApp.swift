// SPDX-License-Identifier: MPL-2.0
import AppKit
import CoreText
import SwiftUI

private enum Theme: String, CaseIterable {
    case system = "как в системе", night = "ночь", paper = "бумага"
    var title: String {
        switch self {
        case .system: L10n.text("System")
        case .night: L10n.text("Night")
        case .paper: L10n.text("Paper")
        }
    }
    var appearance: ColorScheme? {
        switch self {
        case .system: nil
        case .night: .dark
        case .paper: .light
        }
    }
}

@main struct LIPTApp: App {
    @StateObject private var model = SessionModel()
    @AppStorage("theme") private var theme: Theme = .system

    init() {
        for name in ["Inter", "JetBrainsMono"] {
            if let url = Bundle.main.url(forResource: name, withExtension: "ttf") {
                CTFontManagerRegisterFontsForURL(url as CFURL, .process, nil)
            }
        }
    }

    var body: some Scene {
        Window("LIPT", id: "main") {
            Dashboard(model: model, theme: $theme)
                .environment(\.layoutDirection, L10n.usesArabicScript ? .rightToLeft : .leftToRight)
                .preferredColorScheme(theme.appearance)
                .frame(minWidth: 630, minHeight: 540)
        }
        .windowStyle(.hiddenTitleBar)
        .defaultSize(width: 940, height: 640)
        .commands {
            CommandMenu(L10n.text("Tunnel")) {
                Button(model.action) { model.activate() }
                    .keyboardShortcut(.return)
                    .disabled(model.actionUnavailable)
                Button(L10n.text("Next gateway")) { model.rotate() }
                    .keyboardShortcut("r")
                    .disabled(!model.canRotate)
                ForEach(Dashboard.tabs.indices, id: \.self) { index in
                    Button(Dashboard.tabs[index]) { model.tab = index }
                        .keyboardShortcut(KeyEquivalent(Character("\(index + 1)")))
                }
            }
        }

        MenuBarExtra("LIPT", systemImage: model.phase == .up ? "lock.shield.fill" : "shield") {
            StatusMenu(model: model)
                .environment(\.layoutDirection, L10n.usesArabicScript ? .rightToLeft : .leftToRight)
                .preferredColorScheme(theme.appearance)
        }
        .menuBarExtraStyle(.window)
    }
}

private struct Dashboard: View {
    static let tabs = [L10n.text("Routes"), L10n.text("Settings"), L10n.text("Log")]
    @ObservedObject var model: SessionModel
    @Binding var theme: Theme
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.colorSchemeContrast) private var contrast
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    private let icons = ["globe", "slider.horizontal.3", "list.bullet"]
    private var p: Palette { Palette(paper: colorScheme == .light, contrast: contrast == .increased) }

    var body: some View {
        GeometryReader { geometry in
            if geometry.size.width >= 860 {
                HStack(spacing: 0) {
                    console.frame(width: geometry.size.width * 0.43)
                    panel
                }
            } else {
                VStack(spacing: 0) {
                    console.frame(height: model.guardHeld && model.phase == .off ? 320 : 260)
                    panel
                }
            }
        }
        .background(p.panel)
        .tint(p.ink)
        .foregroundStyle(p.ink)
        .font(sans())
        .task { await model.readRoutes() }
        .sheet(isPresented: $model.showRules) { SplitEditor(palette: p) }
        .sheet(isPresented: $model.consent) { consent }
    }

    private var console: some View {
        ZStack {
            p.canvas
            Noise(paper: p.paper, connected: model.phase == .up,
                  staticOnly: reduceMotion || model.consent || model.phase == .off)
                .accessibilityHidden(true)
            VStack(spacing: 0) {
                Spacer(minLength: 12)
                VStack(alignment: .leading, spacing: 26) {
                    Text(model.phase.title)
                        .font(sans(68).weight(model.phase == .up ? .semibold : .regular))
                        .tracking(L10n.usesArabicScript ? 0 : -3.6)
                        .foregroundStyle(p.ink.opacity(model.phase == .off ? 0.75 : 1))
                        .lineLimit(1)
                        .minimumScaleFactor(0.52)
                        .accessibilityAddTraits(.isHeader)
                    Button { model.activate() } label: { Label(model.action, systemImage: "power") }
                        .buttonStyle(InkButton(ink: p.ink, paper: p.canvas, outline: p.outline,
                                              solid: model.phase == .up,
                                              dashed: model.phase == .connecting || model.phase == .recovering))
                        .disabled(model.actionUnavailable)
                    if model.guardHeld && model.phase == .off {
                        Button(L10n.text("Unblock network")) { model.releaseGuard() }
                            .buttonStyle(InkButton(ink: p.ink, paper: p.canvas, outline: p.outline, dashed: true))
                            .disabled(model.profileBusy)
                    }
                    if model.phase == .up, let started = model.started {
                        TimelineView(.periodic(from: .now, by: 1)) { tick in
                            let seconds = max(0, Int(tick.date.timeIntervalSince(started)))
                            Text(String(format: "%02d:%02d:%02d", seconds / 3600, seconds / 60 % 60, seconds % 60)
                                 + "   ↑ " + bytes(model.up) + "   ↓ " + bytes(model.down))
                                .font(mono(11))
                                .foregroundStyle(p.secondary)
                        }
                    }
                }.frame(maxWidth: .infinity, alignment: .leading)
                Spacer(minLength: 12)
                if let message = model.error {
                    Label(message, systemImage: "exclamationmark")
                        .font(mono(11))
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(8)
                        .overlay(Rectangle().stroke(p.outline, style: StrokeStyle(lineWidth: 1, dash: [3, 3])))
                        .padding(.bottom, 8)
                }
                VStack(spacing: 8) {
                    summary(0, model.route.map { "\(model.routeNoun) \($0 + 1)" } ?? L10n.text("Route"),
                            model.multihop ? L10n.text("Two hops") : L10n.text("One hop"))
                    summary(1, "LIPT/H2", "X25519MLKEM768")
                }

            }.padding(.horizontal, 22).padding(.bottom, 20)
        }.clipped()
    }

    private func summary(_ index: Int, _ title: String, _ detail: String) -> some View {
        Button {
            model.tab = index
            if index == 1 { model.showParameters = true }
        } label: {
            HStack(spacing: 8) {
                Image(systemName: index == 0 ? "network" : "waveform.path").accessibilityHidden(true)
                Text(title).font(sans(13).weight(.medium))
                Spacer()
                Text(detail).font(mono(11)).foregroundStyle(p.secondary)
                Image(systemName: "chevron.forward").font(mono(10)).accessibilityHidden(true)
            }.padding(.horizontal, 16).frame(minHeight: 48)
                .background(p.canvas.opacity(0.9), in: RoundedRectangle(cornerRadius: 16))
                .overlay(RoundedRectangle(cornerRadius: 16).stroke(model.tab == index ? p.outline : p.line))
        }.buttonStyle(.plain)
    }

    private var panel: some View {
        VStack(spacing: 0) {
            HStack(spacing: 4) {
                ForEach(Self.tabs.indices, id: \.self) { index in
                    Button { model.tab = index } label: {
                        HStack(spacing: 5) {
                            Image(systemName: icons[index])
                            Text(Self.tabs[index])
                        }.font(sans(12).weight(.medium))
                            .padding(.horizontal, 10).frame(minHeight: 38)
                            .foregroundStyle(model.tab == index ? p.canvas : p.secondary)
                            .background(Capsule().fill(model.tab == index ? p.ink : .clear))
                    }.buttonStyle(.plain).accessibilityAddTraits(model.tab == index ? .isSelected : [])
                }
                Spacer(minLength: 1)

            }.padding(.horizontal, 17).padding(.vertical, 14)
            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    details
                }.padding(24).frame(maxWidth: .infinity, alignment: .leading)
            }
        }.background(p.panel)
    }

    @ViewBuilder private var details: some View {
        switch model.tab {
        case 0:
            label(L10n.text("Connection mode"))
            InkChoices(title: L10n.text("Connection mode"), values: [false, true], selection: $model.multihop,
                       text: { $0 ? L10n.text("Two hops") : L10n.text("One hop") }, palette: p)
                .disabled(model.phase != .off || model.profileBusy)
            if model.profile != nil { label(model.multihop ? L10n.text("Chains") : L10n.text("Gateways")) }
            if model.routeNames.count > 5 { HStack {
                Image(systemName: "magnifyingglass")
                TextField(L10n.text("Search by address or port"), text: $model.routeQuery).textFieldStyle(.plain).font(mono(12))
            }.padding(.horizontal, 12).frame(minHeight: 38)
                .overlay(RoundedRectangle(cornerRadius: 12).stroke(p.line)) }
            if model.profile != nil {
                let matches = model.routeNames.enumerated().filter { model.routeNames.count <= 5 || model.routeQuery.isEmpty || $0.element.contains(model.routeQuery) }
                if matches.isEmpty { Text(model.multihop && model.routeNames.isEmpty ? L10n.text("Import a profile with an entry and an exit node.") : L10n.text("No matching routes")).font(sans(13)).foregroundStyle(p.secondary) }
                VStack(spacing: 6) {
                    ForEach(matches, id: \.offset) { index, address in
                        HStack(spacing: 10) {
                            if model.route == index { Image(systemName: "checkmark.circle.fill").accessibilityLabel(L10n.text("Active gateway")) }
                            Text("\(model.routeNoun) \(index + 1)").font(sans(13).weight(.medium))
                            Spacer()
                            Text(address).font(mono(12)).textSelection(.enabled)
                        }.frame(minHeight: 40)
                    }
                }
            }
            if model.phase == .up && model.routeNames.count > 1 {
                Button(L10n.text("Next gateway")) { model.rotate() }
                    .buttonStyle(InkButton(ink: p.ink, paper: p.panel, outline: p.outline))
                    .disabled(model.waiting)
            }
            Button { model.showRules = true } label: {
                HStack {
                    VStack(alignment: .leading, spacing: 4) {
                        Text(L10n.text("Split tunneling")).font(sans(16).weight(.medium))
                        Text(model.phase == .off ? L10n.text("Apps, domains and subnets") : L10n.text("Disconnect to edit rules")).font(sans(12)).foregroundStyle(p.secondary)
                    }
                    Spacer()
                    Image(systemName: "chevron.forward").font(mono(12))
                }.contentShape(Rectangle())
            }.buttonStyle(.plain).disabled(model.phase != .off).padding(.vertical, 8)
            DisclosureGroup(L10n.text("Signed profile"), isExpanded: $model.showProfile) {
            VStack(alignment: .leading, spacing: 8) {
            if let profile = model.profile {
                row(L10n.text("Generation"), String(profile.generation))
                row(L10n.text("Compatibility"), L10n.format("Format %1$@ · core ABI %2$@", String(profile.format), String(profile.client_abi)))
                row(L10n.text("Expires"), Date(timeIntervalSince1970: profile.expires).formatted(date: .abbreviated, time: .shortened))
            }
            HStack {
                Button(L10n.text("Import…")) { model.importRoutes() }.disabled(model.phase != .off || model.profileBusy)
                Button(L10n.text("Export…")) { model.exportRoutes() }.disabled(model.profileBusy || model.profile == nil)
            }.buttonStyle(InkButton(ink: p.ink, paper: p.panel, outline: p.outline))
            if let message = model.profileMessage { Text(message).font(sans(12)).foregroundStyle(p.secondary) }
            }
            }
        case 1:
            label(L10n.text("Connection protection"))
            Toggle(L10n.text("Block traffic if the tunnel drops"), isOn: $model.strict)
                .toggleStyle(InkSwitch(palette: p))
                .disabled(model.phase != .off || model.guardHeld)
            row(L10n.text("DNS through the tunnel"), "Quad9 · DNS over HTTPS")
            DisclosureGroup(L10n.text("Tunnel parameters"), isExpanded: $model.showParameters) {
                row(L10n.text("Transport"), "HTTP/2 · TLS 1.3")
                row(L10n.text("Key exchange"), "X25519MLKEM768")
                row(L10n.text("Profile signature"), "ML-DSA-65")
                row(L10n.text("Routing"), "IPv4 / IPv6")
                row("MTU", "1280")
                if let name = model.iface { row(L10n.text("Interface"), name) }
            }
            label(L10n.text("Appearance")).padding(.top, 12)
            InkChoices(title: L10n.text("Theme"), values: Theme.allCases, selection: $theme,
                       text: { $0.title }, palette: p)
        default:
            HStack {
                label(L10n.text("Session events"))
                Spacer()
                Button(L10n.text("Copy")) { model.copyLog() }.disabled(model.events.isEmpty)
                Button(L10n.text("Clear")) { model.clear() }.disabled(model.events.isEmpty)
            }.buttonStyle(.borderless)
            if model.events.isEmpty { Text(L10n.text("Events will appear when you connect.")).foregroundStyle(p.secondary) }
            ForEach(Array(model.events.enumerated()), id: \.offset) { _, entry in
                Text(entry).font(mono(11)).textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading).padding(.vertical, 4)
            }
        }
    }

    private var consent: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text(L10n.text("Network access")).font(sans(18).weight(.semibold))
            Text(L10n.text("The LIPT network helper routes traffic and DNS through the VPN. When you disconnect normally, it restores your network settings."))
                .foregroundStyle(p.secondary).fixedSize(horizontal: false, vertical: true)
            HStack {
                Spacer()
                Button(L10n.text("Cancel")) { model.consent = false }
                Button(L10n.text("Continue")) { model.connect() }.keyboardShortcut(.defaultAction)
            }
        }.padding(24).frame(width: 400).background(p.panel)
    }

    private func label(_ title: String) -> some View {
        Text(title).font(sans(16).weight(.medium)).accessibilityAddTraits(.isHeader)
    }
    private func row(_ title: String, _ value: String) -> some View {
        HStack(spacing: 8) {
            Text(title)
            Spacer(minLength: 8)
            Text(value).font(mono()).foregroundStyle(p.secondary).textSelection(.enabled)
        }.frame(minHeight: 40)
            .accessibilityElement(children: .combine)
    }
    private func bytes(_ count: UInt64) -> String {
        if count < 1024 { return L10n.format("%@ B", String(count)) }
        if count < 1048576 { return L10n.format("%.1f KiB", Double(count) / 1024) }
        return L10n.format("%.1f MiB", Double(count) / 1048576)
    }
}

private struct StatusMenu: View {
    @ObservedObject var model: SessionModel
    @Environment(\.openWindow) private var openWindow
    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(model.phase.title).font(sans(24).weight(.medium))
            if let route = model.route { Text("\(model.routeNoun) \(route + 1)").font(mono()) }
            HStack {
                Button(model.action) {
                    if model.phase == .off { openWindow(id: "main"); NSApp.activate() }
                    model.activate()
                }.disabled(model.actionUnavailable)
                if model.phase == .up && model.routeNames.count > 1 {
                    Button(L10n.text("Next gateway")) { model.rotate() }.disabled(model.waiting)
                }
            }
            Button(L10n.text("Open window")) { openWindow(id: "main"); NSApp.activate() }
        }.padding(16).frame(width: 300, alignment: .leading)
    }
}
