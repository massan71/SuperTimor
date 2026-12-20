import Foundation

// MARK: - Provenienza di un file scaricato

/// Da dove arriva un file: attributo di quarantena (app che l'ha scaricato, data) e
/// kMDItemWhereFroms (indirizzo della pagina e del file).
struct DownloadOrigin {
    var agent: String?
    var date: Date?
    var urls: [String] = []
    var quarantined = false

    var hosts: [String] { urls.compactMap { URL(string: $0)?.host?.lowercased() } }
    var isDownload: Bool { quarantined || !urls.isEmpty }

    static func of(_ path: String) -> DownloadOrigin {
        var o = DownloadOrigin()
        if let q = xattrData(path, "com.apple.quarantine").flatMap({ String(data: $0, encoding: .utf8) }) {
            o.quarantined = true
            let f = q.split(separator: ";", omittingEmptySubsequences: false).map(String.init)
            if f.count > 1, let t = UInt64(f[1], radix: 16) { o.date = Date(timeIntervalSince1970: TimeInterval(t)) }
            if f.count > 2, !f[2].isEmpty { o.agent = f[2] }
        }
        if let d = xattrData(path, "com.apple.metadata:kMDItemWhereFroms"),
           let arr = try? PropertyListSerialization.propertyList(from: d, format: nil) as? [String] {
            o.urls = arr.filter { !$0.isEmpty }
        }
        return o
    }

    /// Righe leggibili per i dettagli di un risultato.
    var details: [String] {
        var out: [String] = []
        if let u = urls.first { out.append("scaricato da \(u)") }
        if urls.count > 1 { out.append("pagina di provenienza: \(urls[1])") }
        var s = "scaricato"
        if let a = agent { s += " con \(a)" }
        if let d = date { s += " il \(DateFormatter.localizedString(from: d, dateStyle: .medium, timeStyle: .short))" }
        if agent != nil || date != nil { out.append(s) }
        return out
    }
}

func xattrData(_ path: String, _ name: String) -> Data? {
    let size = getxattr(path, name, nil, 0, 0, XATTR_NOFOLLOW)
    guard size > 0 else { return nil }
    var buf = [UInt8](repeating: 0, count: size)
    guard getxattr(path, name, &buf, size, 0, XATTR_NOFOLLOW) == size else { return nil }
    return Data(buf)
}

// MARK: - App (.app)

enum AppBundle {
    static let ownIDs: Set<String> = ["local.supertimor.app", "local.macscan.app"]

    static let strongSignals = ["finta richiesta di password", "verifica password utente", "reverse shell",
                                "esfiltrazione via Telegram", "esfiltrazione via Discord", "estensione MetaMask"]

    static func isTrusted(_ si: SignInfo) -> Bool { si.signed && !si.adhoc && si.valid != false && si.notarized == true }

    static func bundleID(_ app: URL) -> String? {
        (try? Data(contentsOf: app.appendingPathComponent("Contents/Info.plist")))
            .flatMap { try? PropertyListSerialization.propertyList(from: $0, format: nil) as? [String: Any] }?["CFBundleIdentifier"] as? String
    }

    /// Analisi di un'app: firma e notarizzazione, eseguibile principale, app AppleScript,
    /// contenuto dell'eseguibile. Restituisce punteggio e motivi.
    static func analyze(_ app: URL, _ ctx: ScanContext) -> (score: Int, reasons: [String], excerpt: String?) {
        var score = 0, reasons: [String] = [], excerpt: String?
        let info = (try? Data(contentsOf: app.appendingPathComponent("Contents/Info.plist")))
            .flatMap { try? PropertyListSerialization.propertyList(from: $0, format: nil) as? [String: Any] } ?? [:]
        guard let exeName = info["CFBundleExecutable"] as? String else {
            return (20, ["app senza eseguibile dichiarato in Info.plist"], nil)
        }
        let exe = app.appendingPathComponent("Contents/MacOS/\(exeName)")

        let si = CodeSign.info(app.path, verify: true)
        if si.apple { return (0, [], nil) }
        let downloaded = DownloadOrigin.of(app.path).quarantined
        if isTrusted(si) {
            // Developer ID notarizzato da Apple: contano solo i segnali forti nel contenuto.
        } else if si.valid == false, !si.adhoc, si.authority?.hasPrefix("Developer ID Application") == true, !downloaded {
            score += 20
            reasons.append("firma Developer ID non più valida: file dell'app modificati dopo la firma (succede anche durante un aggiornamento automatico; se non lo sai spiegare, reinstalla l'app)")
        } else {
            let s = !si.signed ? 35 : si.valid == false ? 45 : si.adhoc ? 30 : 15
            score += s
            reasons.append("app \(si.summary)")
        }

        if FileChecks.startsWithShebang(exe.path) {
            score += 30
            reasons.append("l'eseguibile principale è uno script, non un programma compilato")
            if let text = readText(exe) {
                let hits = Heuristics.match(text)
                score += Heuristics.score(hits)
                reasons += hits.map { "\($0.description): «\($0.snippet)»" }
                if !hits.isEmpty { excerpt = Heuristics.excerpt(text, around: hits) }
            }
        } else if MachO.isMachO(exe.path) {
            let m = MachO.analyze(exe.path)
            // Nelle app notarizzate le API di sistema (portachiavi, AppleScript, LaunchAgents) sono normali:
            // contano solo i segnali da stealer veri e propri.
            let strong = m.reasons.filter { r in strongSignals.contains { r.contains($0) } }
            if isTrusted(si) { if !strong.isEmpty { score += m.score; reasons += m.reasons } }
            else { score += m.score; reasons += m.reasons }
        } else if !FileManager.default.fileExists(atPath: exe.path) {
            score += 20; reasons.append("l'eseguibile principale manca")
        }

        // App create con Script Editor (applet AppleScript): usate da molti stealer per mac.
        let scpt = app.appendingPathComponent("Contents/Resources/Scripts/main.scpt")
        if FileManager.default.fileExists(atPath: scpt.path) {
            score += 15
            reasons.append("app AppleScript (applet creato con Script Editor)")
            let d = sh(["osadecompile", scpt.path], timeout: 20)
            if d.code == 0, !d.out.isEmpty {
                let hits = Heuristics.match(d.out)
                score += Heuristics.score(hits)
                reasons += hits.map { "AppleScript – \($0.description): «\($0.snippet)»" }
                reasons += iocHits(in: d.out, ctx.intel)
                if !hits.isEmpty { excerpt = Heuristics.excerpt(d.out, around: hits) }
            } else {
                score += 15
                reasons.append("AppleScript «solo esecuzione»: il codice è stato reso illeggibile")
            }
        }
        if (info["LSUIElement"] as? Bool) == true || (info["LSUIElement"] as? String) == "1" || (info["LSBackgroundOnly"] as? Bool) == true {
            if score >= 30 { score += 5; reasons.append("l'app si nasconde dal Dock") }
        }
        return (score, reasons, excerpt)
    }
}

// MARK: - File scaricati

enum DownloadChecks {
    static let diskImages: Set<String> = ["dmg", "iso", "img", "sparseimage", "sparsebundle", "cdr"]
    static let archives: Set<String> = ["zip", "tar", "tgz", "gz", "bz2", "xz", "7z", "tbz", "txz"]
    static let packages: Set<String> = ["pkg", "mpkg"]
    static let lureNames = ["install", "installer", "setup", "open", "crack", "keygen", "patch", "activat", "launch"]
    static let ignoredHidden: Set<String> = [".DS_Store", ".background", ".VolumeIcon.icns", ".fseventsd", ".Trashes",
                                             ".TemporaryItems", ".DocumentRevisions-V100", ".Spotlight-V100", ".HFS+ Private Directory Data\r", ".journal", ".journal_info_block"]
    static let maxSize = 4 * 1024 * 1024 * 1024

    static func handles(_ url: URL) -> Bool {
        let e = url.pathExtension.lowercased()
        return diskImages.contains(e) || archives.contains(e) || packages.contains(e) || e == "app"
    }

    /// Cerca i download nelle cartelle indicate (fino a 2 livelli): immagini disco, archivi,
    /// pacchetti e app. Senza --deep solo quelli degli ultimi 30 giorni.
    static func run(_ ctx: ScanContext, roots: [URL]) {
        let fm = FileManager.default
        var items: [URL] = []
        for root in roots {
            guard let en = fm.enumerator(at: root, includingPropertiesForKeys: [.creationDateKey],
                                         options: [.skipsPackageDescendants], errorHandler: { _, _ in true }) else { continue }
            for case let u as URL in en {
                if en.level > 2 { en.skipDescendants(); continue }
                guard handles(u) else { continue }
                if u.pathExtension.lowercased() == "app" { en.skipDescendants() }
                if !ctx.deep, let c = (try? u.resourceValues(forKeys: [.creationDateKey]))?.creationDate,
                   Date().timeIntervalSince(c) > 30 * 86400 { continue }
                items.append(u)
            }
        }
        ctx.report.bump("download_analizzati", items.count)
        for (i, u) in items.enumerated() {
            log("Download \(i + 1)/\(items.count): \(u.lastPathComponent)")
            analyze(u, ctx)
        }
    }

    /// Analizza un download e, se serve, aggiunge un unico risultato «download» con la provenienza
    /// e tutto ciò che è stato trovato all'interno.
    static func analyze(_ url: URL, _ ctx: ScanContext) {
        let path = url.path
        let origin = DownloadOrigin.of(path)
        let ext = url.pathExtension.lowercased()
        var score = 0
        var reasons: [String] = []
        var excerpt: String?
        let sha = ext == "app" ? nil : sha256File(path)

        if let sha, let name = ctx.intel.hashes[sha] {
            ctx.report.add(.high, "download", "Download con firma di malware nota: \(name)", path: path,
                           details: origin.details + ["sha256 \(sha)"], score: 100, sha256: sha, target: path)
            return
        }
        for h in Set(origin.hosts) {
            if let d = ctx.intel.domains[h] { score += 70; reasons.append("il sito di provenienza \(h) è nell'elenco delle minacce: \(d)") }
            else if let (s, r) = DomainAge.assess(h) { score += s; reasons.append(r) }
        }
        if let a = origin.agent?.lowercased(), ["telegram", "discord", "whatsapp", "signal", "slack", "skype", "messages"].contains(where: a.contains),
           ext == "dmg" || ext == "pkg" || ext == "app" || ext == "zip" {
            score += 10; reasons.append("programma ricevuto in una chat (\(origin.agent!))")
        }
        let name = url.deletingPathExtension().lastPathComponent.lowercased()
        if ["crack", "keygen", "cracked", "patch", "activator", "torrent", "free download"].contains(where: name.contains) {
            score += 15; reasons.append("il nome indica software craccato, un canale tipico degli stealer")
        }

        var inner: [Finding] = []
        if ext == "app" {
            if let id = AppBundle.bundleID(url), AppBundle.ownIDs.contains(id) { return }
            let r = AppBundle.analyze(url, ctx)
            score += r.score; reasons += r.reasons; excerpt = r.excerpt
            inner += scanInside(url, label: url.lastPathComponent, ctx, appsHandled: true,
                                yaraOnly: AppBundle.isTrusted(CodeSign.info(path, verify: true)))
        } else if let size = (try? FileManager.default.attributesOfItem(atPath: path))?[.size] as? Int, size > maxSize {
            ctx.report.note("Download troppo grande per l'analisi del contenuto: \(tildePath(path))")
        } else if diskImages.contains(ext) {
            let gk = gatekeeper(path, type: "open")
            if gk == false && !isSigned(path) { score += 5 }
            withMountedImage(url, ctx) { mount in inner += scanInside(mount, label: url.lastPathComponent, ctx) }
        } else if packages.contains(ext) {
            let sig = pkgSignature(path)
            if let s = sig.reason { score += sig.score; reasons.append(s) }
            withTemporaryDir { dir in
                let out = dir.appendingPathComponent("pkg")
                let r = sh(["pkgutil", "--expand-full", path, out.path], timeout: 300)
                if r.code == 0 {
                    inner += scanInside(out, label: url.lastPathComponent, ctx)
                    inner += installScripts(out, ctx)
                } else { ctx.report.note("Impossibile aprire il pacchetto \(tildePath(path)): \(r.err.prefix(120))") }
            }
        } else if archives.contains(ext) {
            withTemporaryDir { dir in
                let r = ext == "zip" ? sh(["ditto", "-x", "-k", path, dir.path], timeout: 300)
                                     : sh(["tar", "-xf", path, "-C", dir.path], timeout: 300)
                if r.code == 0 { inner += scanInside(dir, label: url.lastPathComponent, ctx) }
                else { ctx.report.note("Impossibile estrarre \(tildePath(path)): \(r.err.prefix(120))") }
            }
        }

        // Il punteggio del download è quello del contenuto più pericoloso, più i segnali del download stesso.
        if let worst = inner.max(by: { ($0.score ?? 0) < ($1.score ?? 0) }) {
            score += worst.score ?? 0
            if inner.count > 1 { score += min(15, (inner.count - 1) * 5) }
        }
        for f in inner.sorted(by: { ($0.score ?? 0) > ($1.score ?? 0) }).prefix(6) {
            reasons.append("▸ \(f.path): \(f.title)")
            reasons += f.details.prefix(4).map { "    \($0)" }
            if excerpt == nil { excerpt = f.excerpt }
        }
        guard let sev = Severity.fromScore(score), sev >= .low else { return }
        let what = ext != "app" ? "Download sospetto" : origin.isDownload ? "App scaricata sospetta" : "App sospetta"
        ctx.report.add(sev, ext == "app" && !origin.isDownload ? "app" : "download", "\(what): \(url.lastPathComponent)", path: path,
                       details: origin.details + reasons, score: min(score, 100), sha256: sha, excerpt: excerpt, target: path)
    }

    /// Analizza il contenuto di un'immagine disco, archivio o pacchetto in un report a parte.
    /// I percorsi dei risultati diventano «nome-download ▸ percorso interno».
    static func scanInside(_ root: URL, label: String, _ ctx: ScanContext, appsHandled: Bool = false, yaraOnly: Bool = false) -> [Finding] {
        let sub = Report()
        let sctx = ScanContext(report: sub, intel: ctx.intel, deep: ctx.deep)
        sctx.insideContainer = true
        let fm = FileManager.default
        var files: [URL] = [], apps: [URL] = []
        if let en = fm.enumerator(at: root, includingPropertiesForKeys: [.isRegularFileKey, .isSymbolicLinkKey], options: [], errorHandler: { _, _ in true }) {
            for case let u as URL in en {
                if en.level > 8 || files.count > 20000 { en.skipDescendants(); continue }
                let n = u.lastPathComponent
                if n == ".fseventsd" || n == ".Trashes" || n == ".Spotlight-V100" { en.skipDescendants(); continue }
                if u.pathExtension.lowercased() == "app" {
                    if let id = AppBundle.bundleID(u), AppBundle.ownIDs.contains(id) { en.skipDescendants(); continue }
                    // Le app dentro altre app sono coperte dalla firma di quella esterna.
                    if !appsHandled && !u.deletingLastPathComponent().path.contains(".app/") { apps.append(u) }
                }
                let rv = try? u.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey])
                if rv?.isRegularFile == true && rv?.isSymbolicLink != true { files.append(u) }
                // Al primo livello: script da aprire a mano ed eseguibili nascosti sono esche tipiche.
                if en.level == 1 && rv?.isRegularFile == true {
                    let e = u.pathExtension.lowercased()
                    let isScript = ["command", "sh", "tool", "scpt", "applescript", "terminal"].contains(e) || FileChecks.startsWithShebang(u.path)
                    if isScript {
                        sub.add(.medium, "download", "Script da aprire a mano nell'immagine/archivio", path: u.path,
                                details: ["un installer vero è un'app o un pacchetto: uno script al primo livello è una tecnica per aggirare Gatekeeper"],
                                score: 35, target: u.path)
                    } else if n.hasPrefix(".") && !ignoredHidden.contains(n) && (MachO.isMachO(u.path) || FileChecks.startsWithShebang(u.path)) {
                        sub.add(.medium, "download", "Eseguibile nascosto: \(n)", path: u.path, score: 40, target: u.path)
                    }
                }
            }
        }
        // Il Mach-O principale delle app lo analizza AppBundle: qui si saltano per non contarlo due volte.
        // Gli script di installazione dei pacchetti li analizza installScripts.
        let installNames: Set<String> = ["preinstall", "postinstall", "preflight", "postflight"]
        let toScan = yaraOnly ? [] : files.filter { !$0.path.contains(".app/Contents/MacOS/") && !installNames.contains($0.lastPathComponent) }
        DispatchQueue.concurrentPerform(iterations: toScan.count) { i in FileChecks.analyzeFile(toScan[i], sctx) }
        for app in apps {
            let r = AppBundle.analyze(app, sctx)
            if let s = Severity.fromScore(r.score) {
                sub.add(s, "app", "App sospetta: \(app.lastPathComponent)", path: app.path,
                        details: r.reasons, score: r.score, excerpt: r.excerpt, target: app.path)
            }
        }
        FileChecks.yara(sctx, roots: [root])
        let prefix = root.path.hasSuffix("/") ? root.path : root.path + "/"
        return sub.findings.map { f in
            var f = f
            let rel = f.path.hasPrefix(prefix) ? String(f.path.dropFirst(prefix.count)) : (f.path as NSString).lastPathComponent
            f.path = "\(label) ▸ \(rel)"
            return f
        }
    }

    /// Script preinstall/postinstall di un pacchetto: girano come root durante l'installazione.
    static func installScripts(_ dir: URL, _ ctx: ScanContext) -> [Finding] {
        var out: [Finding] = []
        guard let en = FileManager.default.enumerator(at: dir, includingPropertiesForKeys: nil) else { return out }
        for case let u as URL in en where ["preinstall", "postinstall", "preflight", "postflight"].contains(u.lastPathComponent) {
            guard let text = readText(u) else { continue }
            let hits = Heuristics.match(text)
            if !hits.isEmpty {
                let s = Heuristics.score(hits) + 10
                out.append(Finding(id: "", severity: Severity.fromScore(s) ?? .low, category: "download",
                                   title: "Script di installazione (eseguito come amministratore): \(u.lastPathComponent)",
                                   path: u.lastPathComponent, details: hits.map { "\($0.description): «\($0.snippet)»" },
                                   score: s, excerpt: Heuristics.excerpt(text, around: hits)))
            }
        }
        return out
    }

    static func pkgSignature(_ path: String) -> (score: Int, reason: String?) {
        let o = sh(["pkgutil", "--check-signature", path], timeout: 30).out
        if o.contains("no signature") { return (30, "pacchetto di installazione NON firmato") }
        if o.contains("Notarization: trusted by the Apple notary service") || o.contains("signed by a certificate trusted by macOS")
            || o.contains("signed Apple Software") { return (0, nil) }
        if o.contains("Developer ID") { return (10, "pacchetto firmato con Developer ID ma non notarizzato da Apple") }
        if o.contains("Status:") { return (20, "firma del pacchetto non riconosciuta da macOS") }
        return (0, nil)
    }

    static func isSigned(_ path: String) -> Bool { sh(["codesign", "-dv", path], timeout: 20).code == 0 }

    /// Valutazione di Gatekeeper (spctl). nil se non determinabile.
    static func gatekeeper(_ path: String, type: String) -> Bool? {
        let o = sh(["spctl", "-a", "-t", type, "--context", "context:primary-signature", path], timeout: 60)
        if o.err.contains("accepted") || o.code == 0 { return true }
        if o.err.contains("rejected") { return false }
        return nil
    }

    static func withTemporaryDir(_ body: (URL) -> Void) {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("supertimor-\(UUID().uuidString)")
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        body(dir)
    }

    /// Monta l'immagine in sola lettura, senza mostrarla nel Finder e senza aprirla, poi la smonta.
    static func withMountedImage(_ url: URL, _ ctx: ScanContext, _ body: (URL) -> Void) {
        withTemporaryDir { dir in
            let mp = dir.appendingPathComponent("mnt")
            try? FileManager.default.createDirectory(at: mp, withIntermediateDirectories: true)
            let r = sh(["hdiutil", "attach", "-readonly", "-nobrowse", "-noautoopen", "-noverify", "-mountpoint", mp.path, url.path], timeout: 120)
            guard r.code == 0 else {
                ctx.report.note("Impossibile aprire l'immagine disco \(tildePath(url.path)) (cifrata o danneggiata?): \(r.err.split(separator: "\n").first ?? "")")
                return
            }
            defer { _ = sh(["hdiutil", "detach", "-force", mp.path], timeout: 60) }
            body(mp)
        }
    }
}
