import Foundation

let version = "1.4.0"

let usage = """
supertimor — antimalware gratuito per macOS (scansione, euristica, IOC, analisi AI, quarantena, tempo reale)

USO
  supertimor scan [percorsi…] [opzioni]   scansione completa (default: Download, Desktop, /Users/Shared, /tmp, Application Support)
      --quick              salta file e app (solo sistema, persistenza, processi, rete, privacy)
      --deep               verifica completa delle firme (più lenta)
      --depth N            profondità massima nelle cartelle (default 5)
      --min LIVELLO        livello minimo mostrato: info|low|medium|high (default low)
      --json FILE          salva anche il report in JSON
      --online             cerca su VirusTotal/OTX gli hash dei file segnalati (serve la chiave)
      --ai                 analisi dei risultati con l'AI (con Claude chiede conferma prima di inviare)
      --ai-yes             come --ai, senza conferma
      --ai-min LIVELLO     livello minimo delle voci inviate all'AI (default medium)
      --ai-provider P      claude (default) oppure ollama (locale, i dati non escono dal Mac)
      --ai-model MODELLO   modello (default claude-opus-5-5; con Ollama il primo installato, es. qwen2.5)
      --no-baseline        non aggiornare la baseline
      --no-color
  supertimor report --html FILE        esporta l'ultimo report in HTML (--from FILE per uno dello storico)
  supertimor check FILE…                  controlla subito file, app o download (dmg, zip, pkg compresi)
  supertimor analyze [--ai-provider P] [--ai-model M] [--ai-min LIVELLO] [--yes]
                                       analisi AI dell'ultima scansione, senza ripeterla
  supertimor update [--only kev,apple,nvd,osv,malwarebazaar,threatfox,urlhaus,yara,rules]
                                       scarica firme, IOC e vulnerabilità nella cache locale
  supertimor status                       stato delle fonti e della cache
  supertimor remove [ID…] [--min LIVELLO] [--yes]
                                       ferma, scarica e mette in quarantena gli elementi dell'ultima scansione
  supertimor quarantine                   elenca la quarantena
  supertimor restore ID… | --all          ripristina dalla quarantena
  supertimor watch [--notify LIVELLO] [--ai] [--ai-provider P] [--ai-model M] [--install | --uninstall]
                                       monitoraggio in tempo reale (FSEvents)
  supertimor config                       crea il file di configurazione con le chiavi API

Codici di uscita della scansione: 0 pulito, 1 rischio medio, 2 rischio alto.
"""

var args = Array(CommandLine.arguments.dropFirst())
let command = args.first ?? "help"
// Dal vecchio nome MacScan: sposta i dati (il servizio di monitoraggio in esecuzione non tocca i servizi).
Migration.run(touchAgent: command != "watch" || args.contains { ["--install", "--restore", "--uninstall"].contains($0) })
if !args.isEmpty { args.removeFirst() }

func flag(_ name: String) -> Bool {
    if let i = args.firstIndex(of: name) { args.remove(at: i); return true }
    return false
}
func option(_ name: String) -> String? {
    guard let i = args.firstIndex(of: name), i + 1 < args.count else { return nil }
    let v = args[i + 1]; args.removeSubrange(i...i + 1); return v
}
func severityOption(_ name: String, _ def: Severity) -> Severity {
    guard let v = option(name) else { return def }
    guard let s = Severity(name: v) else { print("Livello non valido: \(v)"); exit(64) }
    return s
}

func splitIDs(_ a: [String]) -> [String] {
    a.flatMap { $0.split(whereSeparator: { $0 == " " || $0 == "," }).map(String.init) }
}

let config = Config.load()

/// Impostazioni AI: opzioni da riga di comando, poi file di configurazione, poi valori predefiniti.
func aiSettings() -> AIAnalyzer.Settings {
    var s = AIAnalyzer.Settings()
    let p = (option("--ai-provider") ?? config.ai_provider ?? "claude").lowercased()
    guard let prov = AIAnalyzer.Provider(rawValue: p) else { print("Provider AI non valido: \(p) (usa claude oppure ollama)"); exit(64) }
    s.provider = prov
    let m = option("--ai-model") ?? config.ai_model
    s.model = (m?.isEmpty == false) ? m : nil
    if s.provider == .ollama, s.model?.hasPrefix("claude-") == true { s.model = nil }
    if let h = config.ollama_host, !h.isEmpty { s.ollamaHost = h.hasSuffix("/") ? String(h.dropLast()) : h }
    return s
}

switch command {
case "scan":
    let quick = flag("--quick"), deep = flag("--deep"), online = flag("--online")
    let aiYes = flag("--ai-yes"), ai = flag("--ai") || aiYes
    let noColor = flag("--no-color"), noBaseline = flag("--no-baseline")
    let depth = Int(option("--depth") ?? "") ?? 5
    let minSev = severityOption("--min", .low)
    let aiMin = severityOption("--ai-min", .medium)
    let aiSet = aiSettings()
    let jsonOut = option("--json")
    let paths = args.filter { !$0.hasPrefix("--") }

    let t0 = Date()
    let intel = IntelDB.load()
    let report = Report()
    let ctx = ScanContext(report: report, intel: intel, deep: deep)
    if intel.isEmpty { report.note("Cache delle minacce vuota: esegui `supertimor update` per scaricare firme, IOC e CVE") }
    else if let last = intel.meta.updated.values.max(), let d = ISO8601DateFormatter().date(from: last),
            Date().timeIntervalSince(d) > 7 * 86400 { report.note("Cache delle minacce più vecchia di 7 giorni: esegui `supertimor update`") }

    var steps: [(String, () -> Void)] = [
        ("protezioni di sistema", { SystemChecks.run(ctx) }),
        ("elementi di avvio e persistenza", { PersistenceChecks.run(ctx) }),
        ("processi", { ProcessChecks.run(ctx) }),
        ("rete, DNS, proxy e certificati", { NetworkChecks.run(ctx); Connections.run(ctx) }),
        ("comandi eseguiti nel Terminale", { ShellHistory.run(ctx) }),
        ("cronologia degli eventi", { Timeline.run(ctx) }),
        ("permessi privacy (TCC)", { TCCChecks.run(ctx) }),
        ("estensioni e profili", { ExtensionChecks.run(ctx) }),
        ("estensioni dei browser", { BrowserChecks.run(ctx) }),
    ]
    if !quick {
        let home = Paths.home
        let roots = paths.isEmpty
            ? [home.appendingPathComponent("Downloads"), home.appendingPathComponent("Desktop"),
               URL(fileURLWithPath: "/Users/Shared"), URL(fileURLWithPath: "/private/tmp"),
               URL(fileURLWithPath: "/private/var/tmp"), home.appendingPathComponent("Library/Application Support")]
            : paths.map { URL(fileURLWithPath: ($0 as NSString).expandingTildeInPath) }
        steps.append(("applicazioni e vulnerabilità", { AppChecks.run(ctx) }))
        steps.append(("integrità di app e file importanti", { Integrity.run(ctx, save: !noBaseline && paths.isEmpty) }))
        steps.append(("file", { FileChecks.run(ctx, roots: roots, maxDepth: depth) }))
        let dlRoots = paths.isEmpty ? [home.appendingPathComponent("Downloads"), home.appendingPathComponent("Desktop")] : roots
        steps.append(("file scaricati (immagini disco, archivi, pacchetti, app)", { DownloadChecks.run(ctx, roots: dlRoots) }))
    }
    for (name, fn) in steps { log("Controllo \(name)…"); fn() }

    Engine.correlate(report)
    let hadBaseline = Engine.applyBaseline(report, save: !noBaseline && paths.isEmpty && !quick)
    if online { log("Ricerca online degli hash…"); Engine.onlineLookups(report, config: config) }
    if ai { AIAnalyzer.analyze(report, minSeverity: aiMin, settings: aiSet, assumeYes: aiYes) }

    Engine.save(report, to: Engine.lastReport)
    if paths.isEmpty { History.archive(report) }
    if let j = jsonOut { Engine.save(report, to: URL(fileURLWithPath: (j as NSString).expandingTildeInPath)); print("Report JSON: \(j)") }
    Engine.print(report, min: minSev, color: isatty(1) == 1 && !noColor, elapsed: Date().timeIntervalSince(t0), hadBaseline: hadBaseline || noBaseline || quick || !paths.isEmpty)
    exit(report.worst == .high ? 2 : report.worst == .medium ? 1 : 0)

case "check":
    // Analizza al momento file, app o download indicati (immagini disco, archivi e pacchetti compresi).
    let targets = args.filter { !$0.hasPrefix("--") }
    guard !targets.isEmpty else { print("Indica uno o più file da controllare."); exit(64) }
    let t0 = Date()
    let report = Report()
    let ctx = ScanContext(report: report, intel: IntelDB.load(), deep: true)
    for t in targets {
        let u = URL(fileURLWithPath: (t as NSString).expandingTildeInPath)
        guard FileManager.default.fileExists(atPath: u.path) else { print("Non trovato: \(t)"); continue }
        log("Controllo \(u.lastPathComponent)…")
        if DownloadChecks.handles(u) { DownloadChecks.analyze(u, ctx) }
        else { FileChecks.analyzeFile(u, ctx); FileChecks.yara(ctx, roots: [u]) }
    }
    Engine.correlate(report)
    Engine.print(report, min: severityOption("--min", .low), color: isatty(1) == 1 && !flag("--no-color"),
                 elapsed: Date().timeIntervalSince(t0), hadBaseline: true)
    if report.findings.filter({ $0.severity >= .low }).isEmpty { print("Nessun problema trovato.") }
    exit(report.worst == .high ? 2 : report.worst == .medium ? 1 : 0)

case "report":
    // Esporta l'ultimo report (o quello indicato con --from) in HTML.
    guard let out = option("--html") else { print("Uso: supertimor report --html FILE [--from report.json] [--min LIVELLO]"); exit(64) }
    let src = option("--from").map { URL(fileURLWithPath: ($0 as NSString).expandingTildeInPath) } ?? Engine.lastReport
    guard let report = Engine.loadReport(src) else { print("Nessun report trovato: esegui prima `supertimor scan`."); exit(1) }
    struct Gen: Decodable { let generato: String }
    let gen = (try? Data(contentsOf: src)).flatMap { try? JSONDecoder().decode(Gen.self, from: $0).generato } ?? isoNow()
    let shown = ISO8601DateFormatter().date(from: gen).map { DateFormatter.localizedString(from: $0, dateStyle: .long, timeStyle: .short) } ?? gen
    let url = URL(fileURLWithPath: (out as NSString).expandingTildeInPath)
    do {
        try HTMLExport.render(report, generated: shown, min: severityOption("--min", .low)).write(to: url, atomically: true, encoding: .utf8)
        print("Report salvato in \(url.path)")
    } catch { print("Impossibile salvare il report: \(error.localizedDescription)"); exit(1) }

case "analyze":
    let yes = flag("--yes")
    let aiMin = severityOption("--ai-min", .medium)
    let settings = aiSettings()
    guard let report = Engine.loadReport(Engine.lastReport) else { print("Nessun report trovato: esegui prima `supertimor scan`."); exit(1) }
    AIAnalyzer.analyze(report, minSeverity: aiMin, settings: settings, assumeYes: yes)
    Engine.save(report, to: Engine.lastReport)
    let analyzed = report.findings.filter { $0.ai != nil }
    for f in analyzed { print("\(f.id) \(f.ai!.verdict) (\(f.ai!.risk)/100): \(f.title)") }
    report.notes.filter { $0.hasPrefix("Giudizio AI") }.forEach { print($0) }
    exit(analyzed.isEmpty ? 1 : 0)

case "version", "--version", "-v":
    print("supertimor \(version)")

case "update":
    let only = option("--only").map { Set($0.split(separator: ",").map { String($0).trimmingCharacters(in: .whitespaces) }) }
    print("Aggiornamento delle fonti in \(tildePath(IntelDB.dir.path))")
    Updater.run(config: config, only: only)

case "status":
    let db = IntelDB.load()
    print("Cache: \(tildePath(IntelDB.dir.path))")
    print("Configurazione: \(tildePath(Paths.configFile.path))\(FileManager.default.fileExists(atPath: Paths.configFile.path) ? "" : " (non presente: `supertimor config`)")")
    for s in Updater.allSources {
        let u = db.meta.updated[s].map { "aggiornata \($0), \(db.meta.counts[s] ?? 0) elementi" } ?? "mai aggiornata"
        let e = db.meta.errors[s].map { " — ultimo errore: \($0)" } ?? ""
        print("  \(s.padding(toLength: 14, withPad: " ", startingAt: 0)) \(config.enabled(s) ? u : "disattivata")\(e)")
    }
    print("Hash noti: \(db.hashes.count), domini: \(db.domains.count), IP: \(db.ips.count), CVE KEV: \(db.kev.count)")
    print("Chiavi: abuse.ch \(config.abusech_auth_key?.isEmpty == false ? "✓" : "✗"), VirusTotal \(config.virustotal_api_key?.isEmpty == false ? "✓" : "✗"), OTX \(config.otx_api_key?.isEmpty == false ? "✓" : "✗"), NVD \(config.nvd_api_key?.isEmpty == false ? "✓" : "✗ (facoltativa)"), Claude \(AIAnalyzer.auth() != nil ? "✓" : "✗")")
    let oh = aiSettings().ollamaHost
    if let models = Ollama.installedModels(oh) { print("Ollama: attivo su \(oh), modelli: \(models.isEmpty ? "nessuno" : models.joined(separator: ", "))") }
    else { print("Ollama: non raggiungibile su \(oh)") }

case "remove":
    let yes = flag("--yes")
    let minSev = severityOption("--min", .high)
    exit(Remediation.remove(ids: splitIDs(args.filter { !$0.hasPrefix("--") }), minSeverity: minSev, assumeYes: yes))

case "quarantine":
    Remediation.list()

case "restore":
    guard !args.isEmpty else { print("Indica gli ID da ripristinare (vedi `supertimor quarantine`) oppure --all"); exit(64) }
    exit(Remediation.restore(args == ["--all"] ? args : splitIDs(args)))

case "watch":
    if flag("--uninstall") { exit(Watcher.uninstall()) }
    if flag("--restore") { exit(Watcher.restore()) }
    let install = flag("--install")
    let ai = flag("--ai")
    let notifyArg = option("--notify")
    let provArg = option("--ai-provider"), modelArg = option("--ai-model")
    if install {
        var extra = ai ? ["--ai"] : []
        if let p = provArg { extra += ["--ai-provider", p] }
        if let m = modelArg { extra += ["--ai-model", m] }
        if let n = notifyArg { extra += ["--notify", n] }
        exit(Watcher.install(args: extra))
    }
    if let p = provArg { args += ["--ai-provider", p] }
    if let m = modelArg { args += ["--ai-model", m] }
    let notify = notifyArg.flatMap(Severity.init(name:)) ?? .medium
    Watcher(intel: IntelDB.load(), minNotify: notify, useAI: ai,
            ai: aiSettings()).start()

case "config":
    Paths.ensure(Paths.configDir)
    if FileManager.default.fileExists(atPath: Paths.configFile.path) {
        print("La configurazione esiste già: \(Paths.configFile.path)")
    } else {
        try? Config.template.write(to: Paths.configFile, atomically: true, encoding: .utf8)
        chmod(Paths.configFile.path, 0o600)
        print("Creato \(Paths.configFile.path) (leggibile solo da te). Inserisci le chiavi API che vuoi usare")
        print("(più comodo: app SuperTimor → Impostazioni):")
    }
    print("""
      abusech_auth_key   → MalwareBazaar, ThreatFox, URLhaus (gratuita: https://auth.abuse.ch)
      virustotal_api_key → ricerca hash con --online (gratuita: https://www.virustotal.com)
      otx_api_key        → ricerca hash con --online (gratuita: https://otx.alienvault.com)
      nvd_api_key        → aggiornamenti NVD più veloci (facoltativa: https://nvd.nist.gov/developers/request-an-api-key)
      anthropic_api_key  → analisi AI con Claude (oppure `ant auth login` o la variabile ANTHROPIC_API_KEY)
      Ollama (--ai-provider ollama) → nessuna chiave: installa Ollama e un modello (`ollama pull qwen2.5`)
    Le chiavi si possono anche passare come variabili d'ambiente: ABUSECH_AUTH_KEY, VT_API_KEY, OTX_API_KEY, NVD_API_KEY.
    """)

default:
    print(usage)
}
