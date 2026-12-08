import SwiftUI

final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }
}

@main
struct SubnetScannerApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var delegate

    var body: some Scene {
        Window("Advanced IP Scanner", id: "main") {
            ContentView()
        }
        .defaultSize(width: 1100, height: 600)

        Window("Nmap Scan", id: "nmap") {
            NmapView(model: NmapModel.shared)
        }
        .defaultSize(width: 1100, height: 700)
        .keyboardShortcut("n", modifiers: [.command, .shift])
    }
}
