// SPDX-License-Identifier: MPL-2.0
import AppKit
import SwiftUI

@MainActor final class SessionModel: ObservableObject {
    enum Phase {
        case off, connecting, up, recovering, stopping
        var title: String {
            switch self {
            case .off: L10n.text("Off")
            case .connecting: L10n.text("Connecting")
            case .up: L10n.text("Protected")
            case .recovering: L10n.text("Finding gateway")
            case .stopping: L10n.text("Stopping")
            }
        }
    }
    @Published var phase:Phase = .off
    @Published var route:Int?
    @Published var error:String?
    @Published var events:[String]=[]
    @Published var up:UInt64=0
    @Published var down:UInt64=0
    @Published var started:Date?
    @Published var iface:String?
    @Published var profile:RouteSummary?
    @Published var profileMessage:String?
    @Published var profileBusy=false
    @Published var routeQuery=""
    @Published var tab=0
    @Published var showParameters=false
    @Published var consent=false
    @Published var waiting=false
    @AppStorage("consentShown") var explained=false
    @AppStorage("twoHopMode") var multihop=false
    @AppStorage("guardEnabled") var strict=true
    @Published var guardHeld=FileManager.default.fileExists(atPath:"/var/run/lipt-pf.guard")
    func updateGuard(){ guardHeld=FileManager.default.fileExists(atPath:"/var/run/lipt-pf.guard") }
    var routeNames: [String] { multihop ? (profile?.chains ?? []) : (profile?.routes ?? []) }
    var routeNoun: String { multihop ? L10n.text("Chain") : L10n.text("Gateway") }
    private var child:Process?
    private var stopped=false
    var action:String {switch phase{case .off:return L10n.text("Connect");case .up:return L10n.text("Disconnect");case .stopping:return L10n.text("Stopping");default:return L10n.text("Cancel")}}
    @Published var showRules = false
    @Published var showProfile = false
    func record(_ msg:String){events.append(Date().formatted(date:.omitted,time:.standard)+"  "+msg);if events.count>120{events.removeFirst(events.count-120)}}
    var actionUnavailable: Bool { phase == .stopping || (phase == .off && profileBusy) }
    var canRotate: Bool { phase == .up && !waiting && routeNames.count > 1 }
    func activate(){guard !actionUnavailable else{return};if phase != .off{disconnect();return};if !explained{consent=true}else{connect()}}
    func connect(){
        if guardHeld && !strict {error=L10n.text("Unblock the network in settings first.");consent=false;return}
        if multihop && routeNames.isEmpty {
            error=L10n.text("For two hops, import a signed profile containing a chain.")
            consent=false
            return
        }
        guard child==nil else{return}
        do { try RuntimeFiles.verify() }
        catch { self.error=error.localizedDescription; consent=false; return }
        let url=RuntimeFiles.installed.appendingPathComponent("lipt-session")
        consent=false;explained=true;stopped=false;error=nil;iface=nil;route=nil;up=0;down=0
        phase = .connecting;record(L10n.text("Requesting network interface"))
        let p=Process(),output=Pipe(),diag=Pipe();p.executableURL=url;p.standardOutput=output;p.standardError=diag
        p.arguments=(multihop ? ["--multihop"] : []) + (strict ? ["--guard"] : [])
        child=p
        do{try p.run()}catch{self.error=error.localizedDescription;phase = .off;child=nil;return}
        Task { do {
            for try await line in processLines(output.fileHandleForReading) {
                guard self.child===p else{return}
                do {
                    if let e=try JSONSerialization.jsonObject(with: Data(line.utf8)) as? [String:Any] { event(e) }
                } catch { record(L10n.text("Invalid session event.")) }
            }
        } catch {record(L10n.format("Could not read events (%@)", error.localizedDescription))}
            await Task.detached { p.waitUntilExit() }.value
            if self.child===p{ if p.terminationStatus != 0 && !stopped && self.error==nil {self.error=L10n.text("Could not establish the system tunnel. Check the log.")}
                phase = .off;route=nil;iface=nil;started=nil;child=nil;waiting=false;updateGuard();record(L10n.text("Session ended")); if stopped && guardHeld { releaseGuard() } }
        }
        Task {do{
            for try await line in processLines(diag.fileHandleForReading) {
                guard self.child === p else { return }
                if line.contains("route ") || line.contains("session:") || line.contains("network helper:") || line.contains("error") || line.contains("Error") {
                    record(String(line.prefix(220)))
                }
            }
        }catch{record(L10n.format("Could not read the log (%@)", error.localizedDescription))}}
    }
    func event(_ e:[String:Any]){
        guard phase != .stopping else { return }
        switch e["event"] as? String{
        case "guarded": updateGuard();record(L10n.text("System filter enabled"))
        case "ready": phase = .up;route=e["route"] as? Int;if started==nil{started=Date()};waiting=false;record(L10n.format("Connected · %1$@ %2$@", routeNoun, String((route ?? 0) + 1)))
        case "interface":iface=e["name"] as? String
        case "reconnecting":phase = .recovering;waiting=false;record(L10n.text("Reconnecting"))
        case "traffic":up=(e["up"] as? NSNumber)?.uint64Value ?? 0;down=(e["down"] as? NSNumber)?.uint64Value ?? 0
        default:break
        }
    }
    func rotate(){
        guard canRotate,let p=child,p.isRunning else{return}
        if kill(p.processIdentifier,SIGUSR1)==0{waiting=true;record(L10n.text("Gateway change requested"))}
        else{error=L10n.text("Could not switch gateways")}
    }
    func disconnect(){guard let p=child,p.isRunning else{return};stopped=true;phase = .stopping
        if kill(p.processIdentifier,SIGTERM) != 0 {error=L10n.text("Could not stop the session.")}}
    func releaseGuard(){
        guard phase == .off,!profileBusy else{return};let url=URL(fileURLWithPath:"/Library/Application Support/LIPT/Runtime/lipt-session")
        let p=Process();p.executableURL=url;p.arguments=["--release-guard"];profileBusy=true
        p.terminationHandler={ proc in Task { @MainActor in
            self.profileBusy=false;self.updateGuard()
            if proc.terminationStatus != 0 { self.error=L10n.text("Could not unblock the network.") }
        }}
        do{try p.run()}catch{profileBusy=false;self.error=error.localizedDescription}
    }
    func clear(){events.removeAll()}
    func copyLog(){NSPasteboard.general.clearContents();NSPasteboard.general.setString(events.joined(separator:"\n"),forType:.string)}
}
