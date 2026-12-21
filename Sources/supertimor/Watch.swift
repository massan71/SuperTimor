import Foundation
import CoreServices

/// Monitoraggio in tempo reale con FSEvents: analizza subito i file nuovi o modificati nei punti
/// più usati dal malware e controlla periodicamente processi e connessioni.
/// Rileva, notifica e, se attivato nelle impostazioni, mette in quarantena i download ad alto rischio; non può bloccare l'esecuzione (servirebbe l'entitlement Endpoint Security).
final class Watcher {
    static var shared: Watcher?
    static let agentLabel = "com.supertimor.watch"
    static var agentPlist: URL { Paths.home.appendingPathComponent("Library/LaunchAgents/\(agentLabel).plist") }
    static let logFile = Paths.home.appendingPathComponent("Library/Logs/supertimor.log")

    let intel: IntelDB
    let minNotify: Severity
    let useAI: Bool
    let ai: AIAnalyzer.Settings
    private var pending = Set<String>()
    private let queue = DispatchQueue(label: "supertimor.watch")
    private var seen = Set<String>()
    private var stream: FSEventStreamRef?
    private var primed = false
    private var analyzedDownloads = Set<String>()
    private var historyOffsets: [String: UInt64] = [:]
    private var reportedChains = Set<String>()
    let beacons = BeaconTracker()

    let watchedDirs: [String] = [
        Paths.home.appendingPathComponent("Library/LaunchAgents").path,
        "/Library/LaunchAgents", "/Library/LaunchDaemons",
        Paths.home.appendingPathComponent("Downloads").path,
        Paths.home.appendingPathComponent("Desktop").path,
        "/private/tmp", "/Users/Shared",
        Paths.home.appendingPathComponent("Library/Application Support").path,
        "/Library/Security/SecurityAgentPlugins",
        "/Library/Application Support/com.apple.TCC",
    ]

    init(intel: IntelDB, minNotify: Severity, useAI: Bool, ai: AIAnalyzer.Settings) {
        self.intel = intel; self.minNotify = minNotify; self.useAI = useAI; self.ai = ai
    }

    func start() -> Never {
        Watcher.shared = self
        let dirs = watchedDirs.filter { FileManager.default.fileExists(atPath: $0) }
        out("Monitoraggio avviato su \(dirs.count) cartelle. Ctrl-C per uscire.")
        dirs.forEach { out("  • \(tildePath($0))") }

        let callback: FSEventStreamCallback = { _, _, count, paths, flags, _ in
            guard let arr = unsafeBitCast(paths, to: NSArray.self) as? [String] else { return }
            for i in 0..<count {
                let f = flags[i]
                let relevant = UInt32(kFSEventStreamEventFlagItemCreated | kFSEventStreamEventFlagItemModified |
                                      kFSEventStreamEventFlagItemRenamed | kFSEventStreamEventFlagItemXattrMod)
                if f & relevant != 0 && f & UInt32(kFSEventStreamEventFlagItemIsFile) != 0 {
                    Watcher.shared?.enqueue(arr[i])
                }
            }
        }
        var ctx = FSEventStreamContext(version: 0, info: nil, retain: nil, release: nil, copyDescription: nil)
        let flags = UInt32(kFSEventStreamCreateFlagFileEvents | kFSEventStreamCreateFlagUseCFTypes | kFSEventStreamCreateFlagNoDefer)
        guard let s = FSEventStreamCreate(nil, callback, &ctx, dirs as CFArray,
                                          FSEventStreamEventId(kFSEventStreamEventIdSinceNow), 1.0, flags) else {
            out("Impossibile avviare FSEvents."); exit(1)
        }
        stream = s
        FSEventStreamSetDispatchQueue(s, queue)
        FSEventStreamStart(s)

        // Controllo periodico di processi e connessioni di rete (ogni 2 minuti).
        let timer = DispatchSource.makeTimerSource(queue: queue)
        timer.schedule(deadline: .now() + 5, repeating: 120)
        timer.setEventHandler { [weak self] in self?.periodic() }
        timer.resume()

        // Cronologie del Terminale: si parte dalla fine, contano solo i comandi nuovi.
        for f in ShellHistory.files { historyOffsets[f.path] = ShellHistory.read(f).end }

        signal(SIGINT) { _ in Swift.print("\nMonitoraggio terminato."); exit(0) }
        dispatchMain()
    }

    func enqueue(_ path: String) {
        // Ignora i nostri file e le cache rumorose.
        if path.contains("/supertimor/") || path.hasSuffix(".DS_Store") || path.contains("/Caches/") || path.hasSuffix(".crdownload") || path.hasSuffix(".download")
            || path.contains(".download/") || path.hasSuffix(".part") || path.hasSuffix(".partial") { return }
        let first = pending.isEmpty
        pending.insert(path)
        if first { queue.asyncAfter(deadline: .now() + 2) { [weak self] in self?.flush() } }
    }

    private func flush() {
        var batch = pending; pending.removeAll()
        let report = Report()
        let ctx = ScanContext(report: report, intel: intel, deep: false)
        let launchDirs = PersistenceChecks.launchDirs.map(\.path)
        var yaraTargets: [URL] = []
        for p in batch {
            if let r = p.range(of: ".app/") { batch.remove(p); batch.insert(String(p[..<r.lowerBound]) + ".app") }
        }
        for p in batch where FileManager.default.fileExists(atPath: p) {
            let dir = (p as NSString).deletingLastPathComponent
            if launchDirs.contains(dir) && p.hasSuffix(".plist") {
                PersistenceChecks.analyzeLaunchPlist(URL(fileURLWithPath: p), ctx)
                // Ogni nuovo elemento di avvio viene sempre segnalato, anche se sembra innocuo.
                if report.findings.last?.severity == .info, let i = report.findings.indices.last {
                    report.update { $0[i].severity = .low }
                }
            } else if DownloadChecks.handles(URL(fileURLWithPath: p)) {
                // Download appena arrivato: avvisa prima che venga aperto.
                let key = "\(p)|\((try? FileManager.default.attributesOfItem(atPath: p))?[.size] as? Int ?? 0)"
                if analyzedDownloads.insert(key).inserted { DownloadChecks.analyze(URL(fileURLWithPath: p), ctx) }
            } else if p.hasSuffix("TCC.db") {
                TCCChecks.run(ctx)
            } else {
                FileChecks.analyzeFile(URL(fileURLWithPath: p), ctx)
                yaraTargets.append(URL(fileURLWithPath: p))
            }
        }
        // Regole YARA sui file nuovi (al massimo 20 per giro, per non pesare sul Mac).
        for u in yaraTargets.prefix(20) { FileChecks.yara(ctx, roots: [u]) }
        emit(report)
    }

    private func periodic() {
        let report = Report()
        let ctx = ScanContext(report: report, intel: intel, deep: false)
        ProcessChecks.run(ctx)
        NetworkChecks.run(ctx)
        beacons.sample(ctx)
        report.update { $0.removeAll { $0.severity < .medium } }
        // Comandi nuovi nel Terminale (anche quelli a basso rischio finiscono nella cronologia).
        for f in ShellHistory.files {
            let r = ShellHistory.read(f, from: historyOffsets[f.path] ?? 0)
            historyOffsets[f.path] = r.end
            for c in r.commands { ShellHistory.report(c, ctx, live: true) }
        }
        if !primed {
            // Primo passaggio: memorizza ciò che c'è già, segnala solo le novità successive.
            primed = true
            report.findings.forEach { seen.insert($0.baselineKey) }
            out("Stato iniziale: \(report.findings.count) elementi già noti (vedi `supertimor scan`).")
            return
        }
        emit(report)
    }

    private func emit(_ report: Report) {
        Engine.correlate(report)
        let quarantined = autoQuarantine(report)
        var fresh = report.findings.filter { $0.severity >= .low && seen.insert($0.baselineKey).inserted }
        guard !fresh.isEmpty else { return }
        // Cronologia: ogni novità diventa un evento; una sequenza di eventi in fasi diverse diventa una minaccia.
        // Un file già in quarantena non può proseguire l'infezione: resta nell'elenco della quarantena.
        for f in fresh where f.target.flatMap({ quarantined[$0] }) == nil { if let e = Timeline.event(for: f) { Timeline.record(e) } }
        for c in Timeline.chains(in: Timeline.load(since: Date().addingTimeInterval(-Timeline.window * 2))) {
            let key = "\(c.events[0].date.timeIntervalSince1970)|\(c.events[0].path)|\(c.stages.count)"
            guard reportedChains.insert(key).inserted else { continue }
            let (sev, title, details, score, path) = Timeline.finding(c)
            report.add(sev, "catena", title, path: path, details: details, score: score)
            if let f = report.findings.last { fresh.append(f) }
        }
        if useAI, fresh.contains(where: { $0.severity >= .medium }) {
            AIAnalyzer.analyze(report, minSeverity: .medium, settings: ai, assumeYes: true, maxItems: 10)
        }
        let byId = Dictionary(report.findings.map { ($0.id, $0) }, uniquingKeysWith: { a, _ in a })
        var announced = Set<String>()
        for f0 in fresh {
            let f = byId[f0.id] ?? f0
            out("[\(f.severity.label)] \(f.title) — \(tildePath(f.path))")
            f.details.prefix(6).forEach { out("    - \($0)") }
            if let ai = f.ai { out("    ✦ AI: \(ai.verdict) (\(ai.risk)/100): \(ai.explanation)") }
            if let e = f.target.flatMap({ quarantined[$0] }) {
                // Una sola notifica per file, anche se più controlli lo hanno segnalato.
                if announced.insert(e.id).inserted {
                    out("    → messo in quarantena (\(e.id)); per ripristinarlo: supertimor restore \(e.id)")
                    notifyQuarantined(e)
                }
            } else if f.severity >= minNotify { notify(f) }
        }
        Engine.save(report, to: Paths.cacheDir.appendingPathComponent("watch-last.json"))
    }

    /// Sposta in quarantena i download ad alto rischio, prima di tutto il resto (l'analisi AI può essere lenta).
    private func autoQuarantine(_ report: Report) -> [String: Remediation.Entry] {
        guard AutoQuarantine.enabled else { return [:] }
        var done: [String: Remediation.Entry] = [:]
        var allowed = Set<String>()
        let allowlist = Allowlist.load()
        for f in report.findings where AutoQuarantine.eligible(f) {
            guard let t = f.target, done[t] == nil, !allowed.contains(t) else { continue }
            if !allowlist.isEmpty, let fp = Allowlist.fingerprint(t), allowlist[fp] != nil { allowed.insert(t); continue }
            if let why = Remediation.isProtected(t) { out("Non metto in quarantena \(tildePath(t)): \(why)."); continue }
            let detail = f.details.first { !$0.hasPrefix("scaricato") }
            switch Remediation.quarantine(t, reason: f.title + (detail.map { " — \($0)" } ?? "")) {
            case .ok(let e): done[t] = e
            case .denied: out("Quarantena automatica non riuscita per \(tildePath(t)): permesso negato")
            case .failed(let m): out("Quarantena automatica non riuscita per \(tildePath(t)): \(m)")
            }
        }
        // I file ripristinati dall'utente non vengono più segnalati dal monitoraggio.
        if !allowed.isEmpty { report.update { $0.removeAll { f in f.target.map(allowed.contains) == true } } }
        // Se lo stesso file viene scaricato di nuovo va ricontrollato e segnalato da capo.
        for t in done.keys {
            analyzedDownloads = analyzedDownloads.filter { !$0.hasPrefix(t + "|") }
            for f in report.findings where f.target == t { seen.remove(f.baselineKey) }
        }
        return done
    }

    /// La notifica porta solo l'ID: l'app legge il resto dal registro della quarantena.
    private func notifyQuarantined(_ e: Remediation.Entry) {
        if let app = Watcher.appBundle(), sh(["open", "-g", "-a", app, "supertimor://quarantined?id=\(e.id)"]).code == 0 { return }
        func esc(_ s: String) -> String { s.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"") }
        let name = (e.original as NSString).lastPathComponent
        sh(["osascript", "-e", "display notification \"\(esc("«\(name)» è in quarantena. Per ripristinarlo: supertimor restore \(e.id)"))\" with title \"SuperTimor: download pericoloso bloccato\" sound name \"Basso\""])
    }

    private func notify(_ f: Finding) {
        func esc(_ s: String) -> String { s.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"") }
        let name = (f.path as NSString).lastPathComponent
        let msg = esc(String((f.category == "download" ? "Non aprire «\(name)»: \(f.details.first { !$0.hasPrefix("scaricato") } ?? f.title)"
                                                       : "\(f.title) — \(name)").prefix(200)))
        let title = f.category == "download" ? "Download pericoloso (rischio \(f.severity.label))" : "rischio \(f.severity.label)"
        // Con l'app installata la notifica la mostra SuperTimor.app (con la sua icona); altrimenti osascript.
        if let app = Watcher.appBundle() {
            var c = URLComponents(); c.scheme = "supertimor"; c.host = "notify"
            c.queryItems = [.init(name: "title", value: "SuperTimor: \(title)"),
                            .init(name: "body", value: String((f.category == "download" ? "Non aprire «\(name)»: \(f.details.first { !$0.hasPrefix("scaricato") } ?? f.title)" : "\(f.title) — \(name)").prefix(240))),
                            .init(name: "id", value: f.baselineKey), .init(name: "level", value: f.severity == .high ? "high" : "medium")]
            if let url = c.url?.absoluteString, sh(["open", "-g", "-a", app, url]).code == 0 { return }
        }
        sh(["osascript", "-e", "display notification \"\(msg)\" with title \"SuperTimor: \(esc(title))\" sound name \"Basso\""])
    }

    /// SuperTimor.app che contiene questo comando, oppure quella in /Applications.
    static func appBundle() -> String? {
        if let exe = Bundle.main.executablePath.map({ ($0 as NSString).resolvingSymlinksInPath }),
           let r = exe.range(of: ".app/Contents/") {
            return String(exe[..<r.lowerBound]) + ".app"
        }
        for p in ["/Applications/SuperTimor.app", Paths.home.appendingPathComponent("Applications/SuperTimor.app").path]
        where FileManager.default.fileExists(atPath: p) { return p }
        return nil
    }

    private func out(_ s: String) {
        let line = "\(isoNow()) \(s)"
        Swift.print(line)
        fflush(stdout)
    }

    // MARK: Installazione come servizio all'accesso

    static func install(args: [String]) -> Int32 {
        guard let exe = Bundle.main.executablePath else { return 1 }
        if exe.contains("/.build/") {
            print("Attenzione: stai installando il binario dalla cartella di build. Copialo prima in un percorso stabile, ad es.:")
            print("  sudo cp \(exe) /usr/local/bin/supertimor && /usr/local/bin/supertimor watch --install")
        }
        let plist: [String: Any] = [
            "Label": agentLabel,
            "ProgramArguments": [exe, "watch"] + args,
            "RunAtLoad": true,
            "KeepAlive": true,
            "ProcessType": "Background",
            "StandardOutPath": logFile.path,
            "StandardErrorPath": logFile.path,
        ]
        Paths.ensure(agentPlist.deletingLastPathComponent())
        guard let data = try? PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0),
              (try? data.write(to: agentPlist)) != nil else { print("Impossibile scrivere \(agentPlist.path)"); return 1 }
        sh(["launchctl", "bootout", "gui/\(getuid())", agentPlist.path])
        let o = sh(["launchctl", "bootstrap", "gui/\(getuid())", agentPlist.path])
        // Ricorda che il monitoraggio è attivo: `watch --restore` lo riattiva dopo un aggiornamento con brew.
        Paths.ensure(Paths.configDir)
        if let d = try? JSONEncoder().encode(args) { try? d.write(to: enabledMarker) }
        print(o.code == 0 ? "Monitoraggio installato: parte a ogni accesso. Log: \(tildePath(logFile.path))"
                          : "Plist scritto ma avvio non riuscito: \(o.err)")
        return o.code
    }

    static let enabledMarker = Paths.configDir.appendingPathComponent("watch-enabled.json")

    /// Riattiva il monitoraggio se era attivo (usato dalla cask di Homebrew dopo un aggiornamento).
    static func restore() -> Int32 {
        guard let d = try? Data(contentsOf: enabledMarker) else { return 0 }
        let args = (try? JSONDecoder().decode([String].self, from: d)) ?? []
        return install(args: args)
    }

    static func uninstall() -> Int32 {
        sh(["launchctl", "bootout", "gui/\(getuid())", agentPlist.path])
        try? FileManager.default.removeItem(at: agentPlist)
        try? FileManager.default.removeItem(at: enabledMarker)
        print("Monitoraggio disinstallato.")
        return 0
    }
}
