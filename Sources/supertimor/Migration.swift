import Foundation

/// Passaggio dal vecchio nome (MacScan / macscan) a SuperTimor: sposta impostazioni, cache, quarantena e log
/// nelle nuove cartelle e sostituisce il vecchio servizio di monitoraggio. Non fa nulla se non c'è niente da spostare.
enum Migration {
    static func run(touchAgent: Bool) {
        let fm = FileManager.default
        let home = Paths.home
        let moves: [(String, String)] = [
            (".config/macscan", ".config/supertimor"),
            ("Library/Caches/macscan", "Library/Caches/supertimor"),
            ("Library/Application Support/macscan", "Library/Application Support/supertimor"),
            ("Library/Logs/macscan.log", "Library/Logs/supertimor.log"),
        ]
        var moved: [String] = []
        for (old, new) in moves {
            let o = home.appendingPathComponent(old), n = home.appendingPathComponent(new)
            guard fm.fileExists(atPath: o.path), !fm.fileExists(atPath: n.path) else { continue }
            try? fm.createDirectory(at: n.deletingLastPathComponent(), withIntermediateDirectories: true)
            if (try? fm.moveItem(at: o, to: n)) != nil { moved.append(new) }
        }
        // I percorsi nel registro della quarantena puntano alla vecchia cartella.
        let manifest = home.appendingPathComponent("Library/Application Support/supertimor/Quarantine/manifest.json")
        if let s = try? String(contentsOf: manifest, encoding: .utf8), s.contains("/Application Support/macscan/") {
            try? s.replacingOccurrences(of: "/Application Support/macscan/", with: "/Application Support/supertimor/")
                .write(to: manifest, atomically: true, encoding: .utf8)
        }
        // La cache è ricostruibile: i file della cache vecchia restano validi (stessi nomi).
        if !moved.isEmpty { log("Dati di MacScan spostati in SuperTimor: \(moved.joined(separator: ", "))") }

        guard touchAgent else { return }
        let oldAgent = home.appendingPathComponent("Library/LaunchAgents/com.macscan.watch.plist")
        if fm.fileExists(atPath: oldAgent.path) {
            sh(["launchctl", "bootout", "gui/\(getuid())", oldAgent.path])
            try? fm.removeItem(at: oldAgent)
            log("Vecchio servizio di monitoraggio com.macscan.watch rimosso")
        }
    }
}
