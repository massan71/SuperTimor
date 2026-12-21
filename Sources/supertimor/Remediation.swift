import Foundation

/// Rimozione sicura: ferma i processi, scarica i servizi di avvio e sposta i file in quarantena (ripristinabili).
/// Non cancella mai nulla e rifiuta di toccare file di sistema o firmati da Apple.
enum Remediation {
    struct Entry: Codable {
        let id: String
        let original: String
        let stored: String
        let date: String
        let reason: String
        let permissions: Int?
    }

    static var quarantineRoot: URL {
        getuid() == 0 ? URL(fileURLWithPath: "/Library/Application Support/supertimor/Quarantine")
                      : Paths.home.appendingPathComponent("Library/Application Support/supertimor/Quarantine")
    }
    static var manifestURL: URL { quarantineRoot.appendingPathComponent("manifest.json") }

    static func manifest() -> [Entry] {
        (try? Data(contentsOf: manifestURL)).flatMap { try? JSONDecoder().decode([Entry].self, from: $0) } ?? []
    }
    static func saveManifest(_ m: [Entry]) {
        Paths.ensure(quarantineRoot)
        let enc = JSONEncoder(); enc.outputFormatting = [.prettyPrinted]
        try? enc.encode(m).write(to: manifestURL, options: .atomic)
    }

    /// Modifica il registro con un blocco esclusivo: app, comando e monitoraggio possono scriverlo insieme.
    static func withManifest<T>(_ body: (inout [Entry]) -> T) -> T {
        Paths.ensure(quarantineRoot)
        let fd = open(quarantineRoot.appendingPathComponent(".lock").path, O_CREAT | O_RDWR, 0o600)
        if fd >= 0 { _ = flock(fd, LOCK_EX) }
        defer { if fd >= 0 { _ = flock(fd, LOCK_UN); close(fd) } }
        var m = manifest()
        let r = body(&m)
        saveManifest(m)
        return r
    }

    static let protectedPrefixes = ["/System/", "/usr/bin/", "/usr/sbin/", "/usr/lib/", "/usr/libexec/", "/bin/", "/sbin/",
                                    "/Library/Apple/", "/private/var/db/", "/etc/"]

    static func isProtected(_ path: String) -> String? {
        if protectedPrefixes.contains(where: { path.hasPrefix($0) }) { return "file di sistema protetto" }
        if path == Bundle.main.executablePath { return "è supertimor stesso" }
        if FileManager.default.fileExists(atPath: path), MachO.isMachO(path) || path.hasSuffix(".app"),
           CodeSign.info(path, verify: true).apple { return "firmato da Apple" }
        if path == Paths.home.path || path == "/" || path.hasSuffix("/Downloads") || path.hasSuffix("/Desktop") { return "cartella principale" }
        return nil
    }

    static let manualOnly: [String: String] = [
        "certificati": "Apri Accesso Portachiavi, cerca il certificato e cancellalo (o imposta «Non fidarti mai»).",
        "profili": "Impostazioni di Sistema > Generali > Gestione dispositivi > seleziona il profilo > «−».",
        "terminale": "È un comando già eseguito: se non l'hai lanciato tu, cambia le password da un altro dispositivo, controlla i risultati collegati e valuta di reinstallare macOS.",
        "catena": "Metti in quarantena gli elementi elencati nella sequenza (download, programmi, avvio automatico), poi cambia le password da un altro dispositivo.",
        "privacy": "Impostazioni di Sistema > Privacy e sicurezza > revoca il permesso all'app indicata.",
        "vulnerabilità": "Aggiorna il software indicato all'ultima versione.",
        "sistema": "Ripristina l'impostazione di sicurezza indicata.",
    ]

    static func remove(ids: [String], minSeverity: Severity, assumeYes: Bool) -> Int32 {
        guard let findings = Engine.loadFindings(Engine.lastReport) else {
            print("Nessun report trovato: esegui prima `supertimor scan`."); return 1
        }
        var selected = ids.isEmpty ? findings.filter { $0.severity >= minSeverity } : findings.filter { ids.contains($0.id) }
        // Se una minaccia correlata è selezionata, gli elementi collegati sono già inclusi: evita doppioni.
        var seenTargets = Set<String>()
        selected = selected.filter { f in
            let key = f.plist ?? f.target ?? f.id
            return seenTargets.insert(key).inserted
        }
        guard !selected.isEmpty else { print("Nessun elemento da rimuovere con i criteri indicati."); return 0 }

        var needSudo = false
        var removed = 0
        for f in selected {
            print("\n[\(f.severity.label)] \(f.id) \(f.title)")
            if let manual = manualOnly[f.category] { print("  Da fare a mano: \(manual)"); continue }
            var plan: [String] = []
            if let pids = f.pids, !pids.isEmpty { plan.append("terminare i processi \(pids.map(String.init).joined(separator: ", "))") }
            if let p = f.plist { plan.append("scaricare e mettere in quarantena \(tildePath(p))") }
            if let t = f.target, t != f.plist, FileManager.default.fileExists(atPath: t) {
                if let why = isProtected(t) { print("  Non tocco \(tildePath(t)): \(why).") }
                else { plan.append("mettere in quarantena \(tildePath(t))") }
            }
            guard !plan.isEmpty else { print("  Nessuna azione automatica possibile."); continue }
            plan.forEach { print("  - \($0)") }
            if !assumeYes {
                print("  Procedere? [s/N] ", terminator: "")
                guard let a = readLine()?.lowercased(), ["s", "si", "sì", "y"].contains(a) else { print("  Saltato."); continue }
            }

            if let pids = f.pids { for pid in pids { terminate(pid, expectedExe: f.target) } }
            if let p = f.plist {
                unload(p)
                switch quarantine(p, reason: f.title) {
                case .ok(let e): print("  ✓ \(tildePath(p)) → quarantena (\(e.id))"); removed += 1
                case .denied: needSudo = true; print("  ✗ permesso negato per \(tildePath(p))")
                case .failed(let m): print("  ✗ \(m)")
                }
            }
            if let t = f.target, t != f.plist, FileManager.default.fileExists(atPath: t), isProtected(t) == nil {
                switch quarantine(t, reason: f.title) {
                case .ok(let e): print("  ✓ \(tildePath(t)) → quarantena (\(e.id))"); removed += 1
                case .denied: needSudo = true; print("  ✗ permesso negato per \(tildePath(t))")
                case .failed(let m): print("  ✗ \(m)")
                }
            }
        }
        print("\n\(removed) elementi messi in quarantena in \(tildePath(quarantineRoot.path)).")
        if removed > 0 { print("Per ripristinarli: `supertimor restore <ID>` (elenco con `supertimor quarantine`).") }
        if needSudo { print("Alcuni elementi richiedono privilegi di amministratore: ripeti con `sudo supertimor remove ...`.") }
        return 0
    }

    static func terminate(_ pid: Int, expectedExe: String?) {
        // Verifica che il PID appartenga ancora allo stesso programma (i PID vengono riutilizzati).
        if let exe = expectedExe, let p = ProcessChecks.list()[pid], p.exe != exe { return }
        if kill(pid_t(pid), SIGTERM) == 0 {
            usleep(1_500_000)
            if kill(pid_t(pid), 0) == 0 { kill(pid_t(pid), SIGKILL) }
            print("  ✓ processo \(pid) terminato")
        } else if errno == EPERM {
            print("  ✗ permesso negato per terminare il processo \(pid) (serve sudo)")
        }
    }

    static func unload(_ plist: String) {
        let domain: String
        if plist.hasPrefix("/Library/LaunchDaemons/") { domain = "system" }
        else { domain = "gui/\(getuid())" }
        let o = sh(["launchctl", "bootout", domain, plist])
        if o.code == 0 { print("  ✓ servizio scaricato (\(domain))") }
    }

    enum Outcome { case ok(Entry), denied, failed(String) }

    static func quarantine(_ path: String, reason: String) -> Outcome {
        withManifest { quarantine(path, reason: reason, into: &$0) }
    }

    private static func quarantine(_ path: String, reason: String, into manifest: inout [Entry]) -> Outcome {
        let fm = FileManager.default
        var n = manifest.count
        var id: String
        repeat {
            id = "Q" + String(Int(Date().timeIntervalSince1970)) + String(format: "%03d", n % 1000)
            n += 1
        } while fm.fileExists(atPath: quarantineRoot.appendingPathComponent(id).path)
        let dir = quarantineRoot.appendingPathComponent(id)
        do {
            try fm.createDirectory(at: dir, withIntermediateDirectories: true)
            let dest = dir.appendingPathComponent((path as NSString).lastPathComponent)
            let perms = (try? fm.attributesOfItem(atPath: path))?[.posixPermissions] as? Int
            try fm.moveItem(atPath: path, toPath: dest.path)
            // Toglie i permessi di esecuzione al file in quarantena.
            var isDir: ObjCBool = false
            if fm.fileExists(atPath: dest.path, isDirectory: &isDir), !isDir.boolValue {
                try? fm.setAttributes([.posixPermissions: 0o400], ofItemAtPath: dest.path)
            }
            let e = Entry(id: id, original: path, stored: dest.path, date: isoNow(), reason: reason, permissions: perms)
            manifest.append(e)
            return .ok(e)
        } catch let err as NSError {
            try? fm.removeItem(at: dir)
            if err.code == NSFileWriteNoPermissionError || err.code == 513 || (err.userInfo[NSUnderlyingErrorKey] as? NSError)?.code == Int(EACCES) || (err.userInfo[NSUnderlyingErrorKey] as? NSError)?.code == Int(EPERM) {
                return .denied
            }
            return .failed(err.localizedDescription)
        }
    }

    static func list() {
        let m = manifest()
        guard !m.isEmpty else { print("La quarantena è vuota (\(tildePath(quarantineRoot.path)))."); return }
        for e in m { print("\(e.id)  \(e.date)  \(tildePath(e.original))\n      motivo: \(e.reason)") }
    }

    static func restore(_ ids: [String]) -> Int32 { withManifest { restore(ids, &$0) } }

    private static func restore(_ ids: [String], _ m: inout [Entry]) -> Int32 {
        var failed = false
        let fm = FileManager.default
        let targets = ids == ["--all"] ? m.map(\.id) : ids
        for id in targets {
            guard let i = m.firstIndex(where: { $0.id == id }) else { print("\(id): non trovato"); failed = true; continue }
            let e = m[i]
            if fm.fileExists(atPath: e.original) { print("\(id): esiste già un file in \(e.original)"); failed = true; continue }
            // Consentito prima di spostarlo: il monitoraggio lo vede ricomparire e non deve riprenderlo.
            let allowedBefore = Allowlist.load()
            if let fp = Allowlist.fingerprint(e.stored) {
                var a = allowedBefore; a[fp] = e.original; Allowlist.save(a)
            }
            do {
                try fm.createDirectory(atPath: (e.original as NSString).deletingLastPathComponent, withIntermediateDirectories: true)
                try fm.moveItem(atPath: e.stored, toPath: e.original)
                if let p = e.permissions { try? fm.setAttributes([.posixPermissions: p], ofItemAtPath: e.original) }
                try? fm.removeItem(atPath: (e.stored as NSString).deletingLastPathComponent)
                m.remove(at: i)
                print("\(id): ripristinato in \(tildePath(e.original))" + (e.original.contains("/Launch") ? " (si riattiverà al prossimo login o riavvio)" : ""))
            } catch { Allowlist.save(allowedBefore); failed = true; print("\(id): ripristino non riuscito: \(error.localizedDescription)") }
        }
        return failed ? 1 : 0
    }
}
