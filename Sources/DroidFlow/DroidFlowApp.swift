import AppKit
import CoreImage.CIFilterBuiltins
import DroidFlowCore
import SwiftUI

@main
struct DroidFlowApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var delegate
    @StateObject private var link = LinkModel()
    var body: some Scene {
        Window("DroidFlow", id: "main") {
            Dashboard(link: link)
                .frame(minWidth: 660, minHeight: 490)
        }
        .defaultSize(width: 840, height: 660)
    }
}

final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.regular)
        NSApp.activate(ignoringOtherApps: true)
    }
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }
}

private struct Dashboard: View {
    @ObservedObject var link: LinkModel
    @State private var page: String? = "overview"
    @State private var removing: PhoneIdentity?

    var body: some View {
        NavigationSplitView {
            List(selection: $page) {
                Label("Overview", systemImage: "rectangle.grid.2x2").tag("overview")
                Label("Trusted phones", systemImage: "checkmark.shield").tag("trust")
            }
            .navigationSplitViewColumnWidth(min: 165, ideal: 182)
            .safeAreaInset(edge: .bottom) {
                Text("Android meets macOS").font(.caption).foregroundStyle(.secondary).padding()
            }
        } detail: {
            Form {
                Section("Local network") {
                    if link.multipleCopies {
                        Label("Another copy of DroidFlow is running. Quit the other copy and generate a fresh code here.",
                              systemImage: "exclamationmark.triangle.fill")
                            .foregroundStyle(.orange)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    Label(link.status, systemImage: link.device == nil ? "wifi" : "lock.shield.fill")
                    if let port = link.port, let host = link.address {
                        LabeledContent("Mac address", value: "\(host):\(port)").textSelection(.enabled)
                    }
                    Button(link.enabled ? "Stop sharing" : "Start sharing") {
                        if link.enabled { link.stop() } else { link.start() }
                    }.keyboardShortcut("s", modifiers: [.command, .shift])
                    if let check = link.checkStatus {
                        Text(check).font(.callout).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
                    }
                    if let progress = link.pairingStatus {
                        Text(progress).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                    }
                    if let error = link.error { Text(error).foregroundStyle(.red) }
                }

                if let phone = link.pending {
                    Section("Trust \(phone.name)?") {
                        Text("Compare this phone key with the one on Android. Approve only if they match.")
                        Text(phone.fingerprint).font(.system(.body, design: .monospaced)).textSelection(.enabled)
                        HStack {
                            Button("Decline", role: .destructive) { link.decide(false) }
                            Button("Trust phone") { link.decide(true) }.buttonStyle(.borderedProminent)
                        }
                    }
                } else if let invitation = link.invitation {
                    PairingView(code: invitation, cancel: link.cancelInvitation)
                } else if link.port != nil {
                    Button("Pair an Android phone", systemImage: "qrcode", action: link.invite)
                        .keyboardShortcut("p").buttonStyle(.borderedProminent)
                }

                if page == "trust" {
                    Section("Phones allowed to share device information") {
                        if link.trusted.isEmpty { Text("You haven’t trusted any phones yet.") }
                        ForEach(link.trusted) { phone in
                            VStack(alignment: .leading, spacing: 8) {
                                Text(phone.name).font(.headline)
                                Text(phone.fingerprint).font(.caption.monospaced()).textSelection(.enabled)
                                Button("Forget phone…", role: .destructive) { removing = phone }
                            }
                        }
                    }
                } else if let device = link.device {
                    Section(device.name) {
                        LabeledContent("Manufacturer", value: device.manufacturer)
                        LabeledContent("Model", value: device.model)
                        LabeledContent("Android", value: device.androidVersion)
                        LabeledContent("Battery", value: "\(device.batteryPercent)% " + (device.charging ? "· Charging" : ""))
                        ProgressView(value: Double(device.batteryPercent), total: 100).accessibilityLabel("Battery")
                        LabeledContent("Network", value: device.network)
                        LabeledContent("Available storage", value: ByteCountFormatter.string(fromByteCount: device.availableStorage, countStyle: .file))
                        LabeledContent("Sharing", value: "Device information")
                        if let date = link.updated { LabeledContent("Last sync", value: date.formatted()) }
                    }
                } else if link.invitation == nil && link.pending == nil {
                    ContentUnavailableView("No phone connected", systemImage: "iphone.and.arrow.forward",
                        description: Text("Start sharing on this Mac and connect from DroidFlow on the same private Wi-Fi network."))
                }
            }.formStyle(.grouped)
                .navigationTitle(page == "trust" ? "Trusted phones" : "DroidFlow")
                .alert("Forget this phone?", isPresented: Binding(get: { removing != nil }, set: { if !$0 { removing = nil } })) {
                    Button("Cancel", role: .cancel) {}
                    Button("Forget", role: .destructive) { if let removing { link.forget(removing) } }
                } message: { Text("The phone will need a new pairing code to reconnect.") }
        }
    }
}

private struct PairingView: View {
    let code: PairingCode
    let cancel: () -> Void

    var body: some View {
        Section("Scan in DroidFlow on Android") {
            if let data = try? JSONEncoder().encode(code) {
                if let image = qr(data) {
                    Image(decorative: image, scale: 1).interpolation(.none).resizable()
                        .frame(width: 245, height: 245).padding(18).background(.white)
                        .frame(maxWidth: .infinity)
                }
                Text("On Android, check that \(code.host):\(String(code.port)) and the fingerprint match. Tap **Trust and pair** to send the request. Keep the code private.")
                Text(code.certificateSHA256).font(.caption.monospaced()).textSelection(.enabled)
                DisclosureGroup("Manual pairing code") {
                    Text(String(decoding: data, as: UTF8.self)).font(.caption.monospaced()).textSelection(.enabled)
                }
                HStack {
                    Text("Expires in")
                    Text(Date(timeIntervalSince1970: Double(code.expiresAt) / 1000), style: .timer)
                    Spacer()
                    Button("Cancel", action: cancel)
                }
            }
        }
    }

    private func qr(_ data: Data) -> CGImage? {
        let filter = CIFilter.qrCodeGenerator()
        filter.message = data
        filter.correctionLevel = "M"
        guard let output = filter.outputImage else { return nil }
        return CIContext().createCGImage(output, from: output.extent)
    }
}
