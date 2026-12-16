import SwiftUI
import AppKit

@main
struct DroidFlowApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var delegate
    var body: some Scene {
        WindowGroup("DroidFlow") {
            WelcomeView()
                .frame(minWidth: 620, minHeight: 440)
        }
        .defaultSize(width: 760, height: 520)
    }
}

final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApplication.shared.setActivationPolicy(.regular)
        NSApplication.shared.activate(ignoringOtherApps: true)
    }
}

struct WelcomeView: View {
    var body: some View {
        VStack(alignment: .leading, spacing: 24) {
            Label("DroidFlow", systemImage: "iphone.and.arrow.forward")
                .font(.largeTitle.weight(.semibold))
            Text("Android meets macOS").font(.title2).foregroundStyle(.secondary)
            Divider()
            Text("Development checkpoint").font(.headline)
            Text("The native application and protocol foundations are installed. Secure device pairing is the next implementation phase.")
                .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            Grid(alignment: .leading, horizontalSpacing: 24, verticalSpacing: 12) {
                GridRow { Text("This Mac"); Text(Host.current().localizedName ?? "Mac") }
                GridRow { Text("System"); Text(ProcessInfo.processInfo.operatingSystemVersionString) }
                GridRow { Text("Protocol"); Text("1.0 · draft") }
            }.textSelection(.enabled)
            Spacer()
            Text("No phone is connected. No network listener is running at this checkpoint.")
                .font(.callout).foregroundStyle(.secondary)
        }.padding(40)
    }
}
