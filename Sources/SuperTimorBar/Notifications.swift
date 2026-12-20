import AppKit
import SwiftUI
import UserNotifications

/// Notifiche mostrate da SuperTimor.app (con la sua icona). Il monitoraggio in tempo reale le chiede con
/// `open -g "supertimor://notify?title=…&body=…&id=…"`: se l'app è chiusa, macOS la avvia in background.
@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate, UNUserNotificationCenterDelegate {
    /// Impostato dall'icona nella barra dei menu (sempre presente): apre una finestra dell'app.
    var openWindow: ((String) -> Void)?
    var store: Store?

    func applicationDidFinishLaunching(_ n: Notification) {
        let c = UNUserNotificationCenter.current()
        c.delegate = self
        c.requestAuthorization(options: [.alert, .sound, .badge]) { _, _ in }
    }

    func application(_ application: NSApplication, open urls: [URL]) {
        for u in urls where u.scheme == "supertimor" {
            let q = URLComponents(url: u, resolvingAgainstBaseURL: false)?.queryItems ?? []
            func v(_ k: String) -> String? { q.first { $0.name == k }?.value }
            switch u.host {
            case "notify": post(title: v("title") ?? "SuperTimor", body: v("body") ?? "", id: v("id"), critical: v("level") == "high")
            case "results": show("results")
            default: break
            }
        }
    }

    func post(title: String, body: String, id: String?, critical: Bool) {
        let content = UNMutableNotificationContent()
        content.title = title
        content.body = body
        content.sound = .default
        content.interruptionLevel = critical ? .timeSensitive : .active
        if let id { content.userInfo = ["finding": id] }
        let req = UNNotificationRequest(identifier: id ?? UUID().uuidString, content: content, trigger: nil)
        UNUserNotificationCenter.current().add(req)
        store?.reload()
    }

    func show(_ id: String) {
        NSApp.activate(ignoringOtherApps: true)
        openWindow?(id)
        store?.reload()
    }

    // Mostra le notifiche anche quando l'app è in primo piano.
    nonisolated func userNotificationCenter(_ center: UNUserNotificationCenter, willPresent notification: UNNotification,
                                            withCompletionHandler completion: @escaping (UNNotificationPresentationOptions) -> Void) {
        completion([.banner, .sound, .list])
    }

    // Clic sulla notifica: apre i risultati.
    nonisolated func userNotificationCenter(_ center: UNUserNotificationCenter, didReceive response: UNNotificationResponse,
                                            withCompletionHandler completion: @escaping () -> Void) {
        Task { @MainActor in self.show("results"); completion() }
    }
}

/// Icona della barra dei menu: oltre a disegnare lo stato, dà al delegate il modo di aprire le finestre.
struct MenuBarLabel: View {
    @ObservedObject var store: Store
    let delegate: AppDelegate
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        Image(nsImage: MenuIcon.image(store.running != nil ? .scanning
              : store.worst >= .high ? .danger
              : store.worst >= .medium ? .warning : .ok))
            .onAppear {
                delegate.store = store
                delegate.openWindow = { id in
                    openWindow(id: id)
                    DispatchQueue.main.asyncAfter(deadline: .now() + 0.1) {
                        NSApp.windows.first { $0.title.contains(id == "settings" ? "Impostazioni" : "Risultati") }?.makeKeyAndOrderFront(nil)
                        NSApp.activate(ignoringOtherApps: true)
                    }
                }
            }
    }
}
