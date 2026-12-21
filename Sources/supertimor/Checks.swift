import Foundation

/// Contesto condiviso tra i controlli.
final class ScanContext {
    let report: Report
    let intel: IntelDB
    let deep: Bool
    /// true quando si analizza il contenuto estratto da un'immagine disco, un archivio o un pacchetto.
    var insideContainer = false
    init(report: Report, intel: IntelDB, deep: Bool) { self.report = report; self.intel = intel; self.deep = deep }
}

let interpreters: Set<String> = ["sh", "bash", "zsh", "dash", "ksh", "python", "python2", "python3", "perl",
                                 "ruby", "osascript", "node", "php", "curl", "env", "open", "launchctl"]

// MARK: - Protezioni di sistema

enum SystemChecks {
    static func run(_ ctx: ScanContext) {
        let r = ctx.report
        let sip = sh(["csrutil", "status"]).out
        if sip.contains("enabled") && !sip.contains("disabled") { r.add(.info, "sistema", "SIP (System Integrity Protection) attivo") }
        else if !sip.isEmpty { r.add(.high, "sistema", "SIP disattivato o in configurazione personalizzata", details: [sip.trimmingCharacters(in: .whitespacesAndNewlines)]) }

        let gk = sh(["spctl", "--status"]); let gkt = gk.out + gk.err
        if gkt.contains("enabled") { r.add(.info, "sistema", "Gatekeeper attivo") }
        else if !gkt.isEmpty { r.add(.high, "sistema", "Gatekeeper disattivato") }

        let fv = sh(["fdesetup", "status"]).out
        if fv.contains("On") { r.add(.info, "sistema", "FileVault attivo") }
        else if !fv.isEmpty { r.add(.low, "sistema", "FileVault non attivo") }

        let fw = sh(["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"]).out
        if fw.lowercased().contains("enabled") { r.add(.info, "sistema", "Firewall applicativo attivo") }
        else if !fw.isEmpty { r.add(.low, "sistema", "Firewall applicativo disattivato") }

        for p in ["/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Info.plist",
                  "/Library/Apple/System/Library/CoreServices/XProtect.app/Contents/Info.plist"] {
            if let v = loadPlist(URL(fileURLWithPath: p))?["CFBundleShortVersionString"] as? String {
                r.add(.info, "sistema", "XProtect versione \(v)"); break
            }
        }

        // Aggiornamenti di macOS (fonte: Apple, dalla cache aggiornata con `supertimor update`)
        let current = Inventory.macOSVersion
        if let a = ctx.intel.apple {
            if let latest = a.latestSameMajor, versionLess(current, latest) {
                r.add(.high, "vulnerabilità", "macOS \(current) non aggiornato: disponibile \(latest)",
                      details: ["installa gli aggiornamenti: le versioni precedenti hanno vulnerabilità note",
                                "fonte: \(a.source)"])
            } else {
                r.add(.info, "sistema", "macOS \(current) aggiornato" + (a.latestOverall.map { " (ultima versione pubblicata: \($0))" } ?? ""))
            }
        } else {
            r.add(.info, "sistema", "macOS \(current)")
        }
        let autoUpd = sh(["defaults", "read", "/Library/Preferences/com.apple.SoftwareUpdate", "AutomaticallyInstallMacOSUpdates"]).out
        if autoUpd.trimmingCharacters(in: .whitespacesAndNewlines) == "0" {
            r.add(.low, "sistema", "Installazione automatica degli aggiornamenti macOS disattivata")
        }
    }
}

// MARK: - Persistenza

enum PersistenceChecks {
    static let launchDirs: [URL] = [
        Paths.home.appendingPathComponent("Library/LaunchAgents"),
        URL(fileURLWithPath: "/Library/LaunchAgents"),
        URL(fileURLWithPath: "/Library/LaunchDaemons"),
    ]

    static func run(_ ctx: ScanContext) {
        for d in launchDirs {
            guard let items = try? FileManager.default.contentsOfDirectory(at: d, includingPropertiesForKeys: nil,
                                                                          options: []) else { continue }
            for p in items.sorted(by: { $0.path < $1.path }) where !p.hasDirectoryPath {
                ctx.report.bump("elementi_avvio")
                analyzeLaunchPlist(p, ctx)
            }
        }
        other(ctx)
    }

    /// Analizza un plist di LaunchAgent/LaunchDaemon. Usato anche dal monitoraggio in tempo reale.
    /// Lo stesso programma in esecuzione, anche se avviato dal collegamento di Homebrew. Contano il file o il
    /// contenuto, mai solo il nome: un programma diverso chiamato «supertimor» viene analizzato.
    static func isThisProgram(_ path: String) -> Bool {
        guard let me = Bundle.main.executablePath else { return false }
        func real(_ p: String) -> String { URL(fileURLWithPath: p).resolvingSymlinksInPath().path }
        if real(path) == real(me) { return true }
        guard let a = sha256File(path), let b = sha256File(me) else { return false }
        return a == b
    }

    static func analyzeLaunchPlist(_ plist: URL, _ ctx: ScanContext) {
        let r = ctx.report
        guard let d = loadPlist(plist) else {
            r.add(.low, "persistenza", "Plist di avvio illeggibile o malformato", path: plist.path, plist: plist.path)
            return
        }
        var score = 0
        var reasons: [String] = []
        let label = d["Label"] as? String ?? ""
        var args = (d["ProgramArguments"] as? [Any])?.map { "\($0)" } ?? []
        if args.isEmpty, let s = d["ProgramArguments"] as? String { args = [s] }
        let prog = d["Program"] as? String ?? args.first
        let cmdline = args.isEmpty ? (prog ?? "") : args.joined(separator: " ")
        if label == Watcher.agentLabel, let prog, isThisProgram(prog) {
            r.add(.info, "persistenza", "Monitoraggio supertimor", path: plist.path); return
        }

        if plist.lastPathComponent.hasPrefix(".") { score += 40; reasons.append("il file plist è nascosto") }
        if label.hasPrefix("com.apple.") { score += 30; reasons.append("l'etichetta «\(label)» imita un servizio Apple") }
        if !label.isEmpty && plist.deletingPathExtension().lastPathComponent != label {
            score += 5; reasons.append("nome del file diverso dall'etichetta (\(label))")
        }

        var target = prog
        var excerpt: String? = cmdline
        if let p = prog, interpreters.contains(((p as NSString).lastPathComponent).trimmingCharacters(in: CharacterSet(charactersIn: "0123456789."))) {
            score += 15; reasons.append("esegue un interprete: \((p as NSString).lastPathComponent)")
            if let script = args.dropFirst().first(where: { $0.hasPrefix("/") && FileManager.default.fileExists(atPath: $0) }) {
                target = script
            }
        }
        let hits = Heuristics.match(cmdline)
        score += Heuristics.score(hits)
        reasons += hits.map { "\($0.description): «\($0.snippet)»" }
        reasons += iocHits(in: cmdline, ctx.intel)

        if let t = target {
            if let loc = suspiciousLocation(t) { score += 30; reasons.append("il programma \(loc)") }
            if !FileManager.default.fileExists(atPath: t) {
                score += 5; reasons.append("programma inesistente: \(t)")
            } else if MachO.isMachO(t) || t.hasSuffix(".app") {
                let si = CodeSign.info(t, verify: true)
                let trusted = si.signed && !si.adhoc && si.valid != false && (si.apple || si.notarized == true)
                score += si.riskScore + (trusted ? 0 : 20)  // binario non verificato che si avvia da solo
                reasons.append("programma \(si.summary)")
                if si.apple { score = max(0, score - 40) }
                if MachO.isMachO(t) && !trusted {
                    let m = MachO.analyze(t)
                    score += m.score; reasons += m.reasons
                }
            } else if let text = readText(URL(fileURLWithPath: t)) {
                let sh = Heuristics.match(text)
                score += Heuristics.score(sh)
                reasons += sh.map { "script: \($0.description): «\($0.snippet)»" }
                reasons += iocHits(in: text, ctx.intel)
                if !sh.isEmpty { excerpt = cmdline + "\n--- script ---\n" + Heuristics.excerpt(text, around: sh) }
            }
            if let h = sha256File(t), let name = ctx.intel.hashes[h] {
                score += 100; reasons.append("hash del programma presente nelle firme: \(name)")
            }
        }
        if d["RunAtLoad"] as? Bool == true || d["KeepAlive"] != nil {
            reasons.append("si avvia automaticamente" + (d["KeepAlive"] != nil ? " e viene riavviato se chiuso" : ""))
        }
        let sev = Severity.fromScore(score) ?? .info
        r.add(sev, "persistenza", "Elemento di avvio: \(label.isEmpty ? plist.lastPathComponent : label)",
              path: plist.path, details: ["comando: \(String(cmdline.prefix(300)))"] + reasons, score: score,
              sha256: target.flatMap { sha256File($0) }, excerpt: excerpt, plist: plist.path, target: target)
    }

    static func other(_ ctx: ScanContext) {
        let r = ctx.report
        for key in ["LoginHook", "LogoutHook"] {
            let o = sh(["defaults", "read", "com.apple.loginwindow", key])
            if o.code == 0, !o.out.isEmpty {
                r.add(.medium, "persistenza", "\(key) configurato (meccanismo obsoleto spesso usato dal malware)",
                      details: [o.out.trimmingCharacters(in: .whitespacesAndNewlines)], score: 45,
                      target: o.out.trimmingCharacters(in: .whitespacesAndNewlines))
            }
        }

        let cron = sh(["crontab", "-l"])
        let lines = cron.out.split(separator: "\n").filter { !$0.hasPrefix("#") && !$0.trimmingCharacters(in: .whitespaces).isEmpty }
        if cron.code == 0, !lines.isEmpty {
            let hits = Heuristics.match(cron.out)
            let score = 30 + Heuristics.score(hits)
            r.add(Severity.fromScore(score) ?? .low, "persistenza", "Crontab utente presente",
                  details: lines.prefix(10).map(String.init) + hits.map { "\($0.description): «\($0.snippet)»" },
                  score: score, excerpt: cron.out)
        }
        if let tabs = try? FileManager.default.contentsOfDirectory(atPath: "/usr/lib/cron/tabs") {
            for t in tabs { r.add(.medium, "persistenza", "Crontab di sistema per l'utente «\(t)»", path: "/usr/lib/cron/tabs/\(t)", score: 40) }
        }

        // Shell profile (iniezione di comandi all'apertura del Terminale)
        let profiles = [".zshrc", ".zprofile", ".zshenv", ".zlogin", ".bashrc", ".bash_profile", ".profile", ".config/fish/config.fish"]
            .map { Paths.home.appendingPathComponent($0) }
            + ["/etc/zshenv", "/etc/zprofile", "/etc/zshrc", "/etc/profile", "/etc/bashrc"].map { URL(fileURLWithPath: $0) }
        for p in profiles {
            guard let text = readText(p) else { continue }
            r.bump("profili_shell")
            let hits = Heuristics.match(text)
            if !hits.isEmpty {
                let score = Heuristics.score(hits)
                r.add(Severity.fromScore(score) ?? .low, "persistenza", "Comandi sospetti in \(tildePath(p.path))", path: p.path,
                      details: hits.map { "\($0.description): «\($0.snippet)»" }, score: score,
                      excerpt: Heuristics.excerpt(text, around: hits))
            }
        }

        // Plugin di autorizzazione, ScriptingAdditions, regole emond, estensioni di periodic
        let dirs: [(String, String)] = [
            ("/Library/Security/SecurityAgentPlugins", "Plugin di autorizzazione"),
            ("/Library/ScriptingAdditions", "ScriptingAddition"),
            (Paths.home.appendingPathComponent("Library/ScriptingAdditions").path, "ScriptingAddition utente"),
            ("/etc/emond.d/rules", "Regola emond"),
            ("/Library/DirectoryServices/PlugIns", "Plugin DirectoryServices"),
            ("/Library/Audio/Plug-Ins/HAL", "Plugin audio HAL"),
        ]
        for (dir, title) in dirs {
            guard let items = try? FileManager.default.contentsOfDirectory(atPath: dir) else { continue }
            for i in items where i != ".DS_Store" {
                let p = (dir as NSString).appendingPathComponent(i)
                let si = CodeSign.info(p, verify: true)
                if si.apple { continue }
                let score = 15 + si.riskScore
                r.add(Severity.fromScore(score) ?? .low, "persistenza", "\(title) di terze parti: \(i)", path: p,
                      details: [si.summary], score: score, target: p)
            }
        }

        // Elementi di login e in background (macOS 13+): l'elenco completo richiede root.
        if getuid() == 0 {
            let o = sh(["sfltool", "dumpbtm"], timeout: 90).out
            let rx = try! NSRegularExpression(pattern: #"Executable Path:\s*(\S.*)"#)
            var seen = Set<String>()
            for m in rx.matches(in: o, range: NSRange(o.startIndex..., in: o)) {
                guard let rr = Range(m.range(at: 1), in: o) else { continue }
                let exe = String(o[rr]).trimmingCharacters(in: .whitespaces)
                guard seen.insert(exe).inserted, !exe.hasPrefix("/System/") else { continue }
                var score = 0; var reasons: [String] = []
                if let loc = suspiciousLocation(exe) { score += 50; reasons.append(loc) }
                if FileManager.default.fileExists(atPath: exe) {
                    let si = CodeSign.info(exe); score += si.riskScore; reasons.append(si.summary)
                }
                if let s = Severity.fromScore(score) {
                    r.add(s, "persistenza", "Elemento di login/background sospetto", path: exe, details: reasons, score: score, target: exe)
                }
            }
        } else {
            r.note("Elementi di login e in background: esegui con sudo per l'elenco completo (sfltool dumpbtm)")
        }
    }
}

// MARK: - Processi e albero dei processi

struct Proc { let pid: Int; let ppid: Int; let user: String; let exe: String }

enum ProcessChecks {
    static func list() -> [Int: Proc] {
        var procs: [Int: Proc] = [:]
        for line in sh(["ps", "-axww", "-o", "pid=,ppid=,user=,comm="]).out.split(separator: "\n") {
            let parts = line.split(separator: " ", maxSplits: 3, omittingEmptySubsequences: true)
            guard parts.count == 4, let pid = Int(parts[0]), let ppid = Int(parts[1]) else { continue }
            procs[pid] = Proc(pid: pid, ppid: ppid, user: String(parts[2]), exe: String(parts[3]))
        }
        return procs
    }

    static func chain(_ pid: Int, _ procs: [Int: Proc]) -> String {
        var out: [String] = []
        var cur = procs[pid]?.ppid
        var guardN = 0
        while let c = cur, c > 1, let p = procs[c], guardN < 8 {
            out.append("\((p.exe as NSString).lastPathComponent)(\(p.pid))"); cur = p.ppid; guardN += 1
        }
        out.append("launchd(1)")
        return out.joined(separator: " ← ")
    }

    static func run(_ ctx: ScanContext) {
        let r = ctx.report
        let procs = list()
        r.bump("processi", procs.count)
        var byExe: [String: [Proc]] = [:]
        for p in procs.values where p.exe.hasPrefix("/") { byExe[p.exe, default: []].append(p) }

        for (exe, ps) in byExe {
            if exe.hasPrefix("/System/") || exe.hasPrefix("/usr/libexec/") || exe.hasPrefix("/usr/sbin/") || exe.hasPrefix("/sbin/") { continue }
            var score = 0; var reasons: [String] = []
            let loc = suspiciousLocation(exe)
            if let loc { score += 35; reasons.append("l'eseguibile \(loc)") }
            if !FileManager.default.fileExists(atPath: exe) {
                score += 45; reasons.append("l'eseguibile è stato cancellato dal disco mentre è in esecuzione")
            } else if !exe.hasPrefix("/bin/") && !exe.hasPrefix("/usr/bin/") {
                let si = CodeSign.info(exe, verify: loc != nil || ctx.deep)
                if !si.apple { score += si.riskScore; if si.riskScore > 0 { reasons.append(si.summary) } }
                if si.riskScore > 0 || loc != nil {
                    let m = MachO.analyze(exe); score += m.score / 2; reasons += m.reasons
                }
            }
            // Interpreti avviati da genitori insoliti (es. un'app nei Download che lancia osascript o curl)
            let name = (exe as NSString).lastPathComponent
            if interpreters.contains(name) {
                for p in ps {
                    if let parent = procs[p.ppid], suspiciousLocation(parent.exe) != nil || parent.exe.contains("/Downloads/") {
                        score += 40; reasons.append("\(name) avviato da \(parent.exe)")
                    }
                    if name == "osascript" { score += 10; reasons.append("osascript in esecuzione") }
                }
            }
            if let h = sha256File(exe), let n = ctx.intel.hashes[h] { score += 100; reasons.append("hash presente nelle firme: \(n)") }
            if let s = Severity.fromScore(score) {
                let first = ps[0]
                r.add(s, "processi", "Processo sospetto: \(name)", path: exe,
                      details: reasons + ["PID: \(ps.map { String($0.pid) }.joined(separator: ", ")), utente \(first.user)",
                                          "catena: \(name)(\(first.pid)) ← \(chain(first.pid, procs))"],
                      score: score, pids: ps.map(\.pid), target: exe)
            }
        }
    }
}

// MARK: - Rete: connessioni attive, DNS, proxy, hosts, certificati radice

enum NetworkChecks {
    static func run(_ ctx: ScanContext) {
        let r = ctx.report
        let procs = ProcessChecks.list()
        let o = sh(["lsof", "-nP", "-iTCP", "-iUDP", "-F", "pcn"], timeout: 60).out
        var pid = 0, cmd = ""
        var conns = 0
        var seen = Set<String>()
        for line in o.split(separator: "\n") {
            guard let t = line.first else { continue }
            let v = String(line.dropFirst())
            switch t {
            case "p": pid = Int(v) ?? 0
            case "c": cmd = v
            case "n":
                guard v.contains("->") else { continue }
                conns += 1
                let remote = String(v.split(separator: ">").last ?? "")
                let ip = remote.hasPrefix("[") ? String(remote.dropFirst().split(separator: "]").first ?? "")
                                               : String(remote.split(separator: ":").first ?? "")
                let exe = procs[pid]?.exe ?? cmd
                if let ioc = ctx.intel.ips[ip], seen.insert("\(pid)|\(ip)").inserted {
                    r.add(.high, "rete", "Connessione verso un indirizzo malevolo noto: \(ip)", path: exe,
                          details: ["processo: \(cmd) (PID \(pid))", ioc], score: 100, pids: [pid], target: exe)
                } else if suspiciousLocation(exe) != nil, seen.insert("loc|\(pid)").inserted {
                    r.add(.medium, "rete", "Processo da posizione sospetta con connessioni di rete: \(cmd)", path: exe,
                          details: ["PID \(pid) → \(remote)"], score: 45, pids: [pid], target: exe)
                }
            default: break
            }
        }
        r.bump("connessioni", conns)

        // Proxy di sistema
        let proxy = sh(["scutil", "--proxy"]).out
        var proxyDetails: [String] = []
        for key in ["HTTPEnable", "HTTPSEnable", "SOCKSEnable", "ProxyAutoConfigEnable"] where proxy.contains("\(key) : 1") {
            proxyDetails.append(key)
        }
        if !proxyDetails.isEmpty {
            let lines = proxy.split(separator: "\n").map { $0.trimmingCharacters(in: .whitespaces) }
                .filter { $0.hasPrefix("HTTPProxy") || $0.hasPrefix("HTTPSProxy") || $0.hasPrefix("SOCKSProxy") || $0.hasPrefix("ProxyAutoConfigURLString") }
            r.add(.medium, "rete", "Proxy di sistema attivo", details: proxyDetails + lines +
                  ["se non l'hai configurato tu o la tua azienda, il traffico potrebbe essere intercettato"], score: 45)
        }

        // Server DNS
        let dns = sh(["scutil", "--dns"]).out
        let servers = Set(dns.split(separator: "\n").compactMap { l -> String? in
            let t = l.trimmingCharacters(in: .whitespaces)
            guard t.hasPrefix("nameserver[") else { return nil }
            return t.components(separatedBy: ": ").last
        })
        for s in servers where ctx.intel.ips[s] != nil {
            r.add(.high, "rete", "Server DNS malevolo noto: \(s)", details: [ctx.intel.ips[s]!], score: 100)
        }
        if !servers.isEmpty { r.add(.info, "rete", "Server DNS in uso: \(servers.sorted().joined(separator: ", "))") }

        // /etc/hosts
        if let hosts = try? String(contentsOfFile: "/etc/hosts", encoding: .utf8) {
            let defaults: Set<String> = ["localhost", "broadcasthost"]
            let protected = ["apple.com", "icloud.com", "google.com", "microsoft.com", "virustotal.com", "malwarebytes.com",
                             "objective-see.org", "mzstatic.com", "github.com", "bank", "paypal.com"]
            for line in hosts.split(separator: "\n") {
                let t = line.trimmingCharacters(in: .whitespaces)
                guard !t.hasPrefix("#"), !t.isEmpty else { continue }
                let parts = t.split(whereSeparator: { $0 == " " || $0 == "\t" }).map(String.init)
                guard parts.count >= 2 else { continue }
                let names = parts.dropFirst().filter { !defaults.contains($0) }
                guard !names.isEmpty else { continue }
                if names.contains(where: { n in protected.contains { n.hasSuffix($0) || n.contains($0) } }) {
                    r.add(.high, "rete", "/etc/hosts reindirizza un dominio importante", path: "/etc/hosts", details: [t], score: 75)
                } else if names.contains(where: { ctx.intel.domains[$0.lowercased()] != nil }) {
                    r.add(.medium, "rete", "/etc/hosts contiene un dominio malevolo noto", path: "/etc/hosts", details: [t], score: 40)
                } else {
                    r.add(.low, "rete", "Voce personalizzata in /etc/hosts", path: "/etc/hosts", details: [t], score: 20)
                }
            }
        }

        // Certificati radice aggiunti dall'utente o dall'amministratore
        for (flag, who) in [([String](), "utente"), (["-d"], "amministratore")] {
            let out = sh(["security", "dump-trust-settings"] + flag).out
            let names = out.split(separator: "\n").compactMap { l -> String? in
                let t = l.trimmingCharacters(in: .whitespaces)
                guard t.hasPrefix("Cert "), let i = t.firstIndex(of: ":") else { return nil }
                return String(t[t.index(after: i)...]).trimmingCharacters(in: .whitespaces)
            }
            for n in names {
                r.add(.medium, "certificati", "Certificato radice attendibile aggiunto (\(who)): \(n)",
                      details: ["un certificato radice aggiunto permette di intercettare il traffico HTTPS",
                                "è normale solo se installato da te, dall'azienda o da un software di sviluppo/VPN"], score: 40)
            }
        }
    }

    /// Cerca domini/IP noti come malevoli all'interno di un testo.
    static func extractHosts(_ text: String) -> [String] {
        let rx = try! NSRegularExpression(pattern: #"(?:https?://)?((?:[a-z0-9-]+\.)+[a-z]{2,}|\d{1,3}(?:\.\d{1,3}){3})"#, options: [.caseInsensitive])
        return rx.matches(in: text, range: NSRange(text.startIndex..., in: text)).compactMap {
            Range($0.range(at: 1), in: text).map { String(text[$0]).lowercased() }
        }
    }
}

func iocHits(in text: String, _ intel: IntelDB) -> [String] {
    guard !intel.domains.isEmpty || !intel.ips.isEmpty else { return [] }
    var out: [String] = []
    for h in Set(NetworkChecks.extractHosts(text)) {
        if let d = intel.domains[h] ?? intel.ips[h] { out.append("contatta \(h) — \(d)") }
    }
    return out
}

// MARK: - Permessi privacy (TCC)

enum TCCChecks {
    static let services: [String: (String, Int)] = [
        "kTCCServiceSystemPolicyAllFiles": ("Accesso completo al disco", 25),
        "kTCCServiceAccessibility": ("Accessibilità (controllo del Mac)", 25),
        "kTCCServiceScreenCapture": ("Registrazione schermo", 20),
        "kTCCServiceListenEvent": ("Monitoraggio input (tastiera)", 25),
        "kTCCServicePostEvent": ("Invio di eventi di input", 15),
        "kTCCServiceCamera": ("Fotocamera", 15),
        "kTCCServiceMicrophone": ("Microfono", 15),
        "kTCCServiceAppleEvents": ("Automazione di altre app", 10),
        "kTCCServiceEndpointSecurityClient": ("Endpoint Security", 10),
        "kTCCServiceDeveloperTool": ("Strumenti per sviluppatori", 5),
    ]

    static func run(_ ctx: ScanContext) {
        let r = ctx.report
        let dbs = [Paths.home.appendingPathComponent("Library/Application Support/com.apple.TCC/TCC.db").path,
                   "/Library/Application Support/com.apple.TCC/TCC.db"]
        var readAny = false
        for db in dbs {
            let o = sh(["sqlite3", "-readonly", "-separator", "\t", db,
                        "SELECT service, client, client_type FROM access WHERE auth_value = 2;"])
            guard o.code == 0 else { continue }
            readAny = true
            for line in o.out.split(separator: "\n") {
                let p = line.split(separator: "\t", omittingEmptySubsequences: false).map(String.init)
                guard p.count >= 3, let (svc, w) = services[p[0]] else { continue }
                let client = p[1]
                let isPath = p[2] == "1"
                r.bump("permessi_tcc")
                var score = 0; var reasons = ["permesso: \(svc)"]
                var path = ""
                if isPath {
                    path = client
                    if let loc = suspiciousLocation(client) { score += 50; reasons.append("il programma \(loc)") }
                    if FileManager.default.fileExists(atPath: client) {
                        let si = CodeSign.info(client); score += si.riskScore; reasons.append(si.summary)
                        if si.riskScore > 0 { score += w }
                    } else { reasons.append("il programma non esiste più") }
                } else if client.hasPrefix("com.apple.") { continue }
                let sev = Severity.fromScore(score) ?? .info
                r.add(sev, "privacy", "\(svc): \(isPath ? (client as NSString).lastPathComponent : client)",
                      path: path, details: reasons, score: score, target: isPath ? client : nil)
            }
        }
        if !readAny {
            r.note("Permessi privacy (TCC): concedi l'Accesso completo al disco al Terminale per leggerli")
        }
    }
}

// MARK: - Estensioni kernel/sistema e profili di configurazione

enum ExtensionChecks {
    static func run(_ ctx: ScanContext) {
        let r = ctx.report
        let k = sh(["kmutil", "showloaded", "--list-only"], timeout: 60).out
        let rx = try! NSRegularExpression(pattern: #"\s([A-Za-z0-9_.\-]+)\s+\("#)
        for line in k.split(separator: "\n").map(String.init) {
            if let m = rx.firstMatch(in: line, range: NSRange(line.startIndex..., in: line)),
               let rr = Range(m.range(at: 1), in: line), !line[rr].hasPrefix("com.apple.") {
                r.add(.low, "estensioni", "Estensione kernel di terze parti caricata: \(line[rr])", score: 20)
            }
        }
        for line in sh(["systemextensionsctl", "list"]).out.split(separator: "\n") where line.contains("[activated") && !line.contains("com.apple.") {
            r.add(.info, "estensioni", "Estensione di sistema attiva", details: [line.trimmingCharacters(in: .whitespaces)])
        }
        let prof = sh(getuid() == 0 ? ["profiles", "list", "-all"] : ["profiles", "list"]).out
        let prx = try! NSRegularExpression(pattern: #"profileIdentifier:\s*(\S+)"#)
        for m in prx.matches(in: prof, range: NSRange(prof.startIndex..., in: prof)) {
            if let rr = Range(m.range(at: 1), in: prof) {
                r.add(.medium, "profili", "Profilo di configurazione installato: \(prof[rr])",
                      details: ["un profilo può imporre proxy, DNS, certificati o estensioni: verifica che sia voluto"], score: 40)
            }
        }
        if getuid() != 0 { r.note("Profili di configurazione di sistema: esegui con sudo per l'elenco completo") }
    }
}

// MARK: - Estensioni dei browser

enum BrowserChecks {
    static let roots: [String: String] = [
        "Chrome": "Library/Application Support/Google/Chrome",
        "Brave": "Library/Application Support/BraveSoftware/Brave-Browser",
        "Edge": "Library/Application Support/Microsoft Edge",
        "Arc": "Library/Application Support/Arc/User Data",
        "Vivaldi": "Library/Application Support/Vivaldi",
        "Opera": "Library/Application Support/com.operasoftware.Opera",
    ]
    static let risky: Set<String> = ["<all_urls>", "webRequest", "webRequestBlocking", "nativeMessaging", "proxy", "debugger",
                                     "cookies", "clipboardRead", "management", "*://*/*", "http://*/*", "https://*/*"]

    static func run(_ ctx: ScanContext) {
        let fm = FileManager.default
        for (browser, rel) in roots {
            let root = Paths.home.appendingPathComponent(rel)
            guard let profiles = try? fm.contentsOfDirectory(atPath: root.path) else { continue }
            for prof in profiles {
                let extRoot = root.appendingPathComponent(prof).appendingPathComponent("Extensions")
                guard let exts = try? fm.contentsOfDirectory(atPath: extRoot.path) else { continue }
                for ext in exts {
                    let ed = extRoot.appendingPathComponent(ext)
                    guard let vers = try? fm.contentsOfDirectory(atPath: ed.path), let v = vers.sorted().last,
                          let data = try? Data(contentsOf: ed.appendingPathComponent(v).appendingPathComponent("manifest.json")),
                          let man = jsonObject(data) as? [String: Any] else { continue }
                    ctx.report.bump("estensioni_browser")
                    var name = man["name"] as? String ?? ext
                    if name.hasPrefix("__MSG_") { name = "\(ext) (\(name))" }
                    let perms = Set(((man["permissions"] as? [Any] ?? []) + (man["host_permissions"] as? [Any] ?? [])).map { "\($0)" })
                    let bad = perms.intersection(risky).sorted()
                    var score = min(bad.count * 5, 25)
                    var details = ["profilo: \(prof)", "id: \(ext)"]
                    if !bad.isEmpty { details.append("permessi ampi: \(bad.joined(separator: ", "))") }
                    if let u = man["update_url"] as? String, !u.contains("google.com"), !u.contains("microsoft.com") {
                        score += 30; details.append("si aggiorna da una fonte esterna allo store: \(u)")
                    }
                    if let s = Severity.fromScore(score) {
                        ctx.report.add(s, "browser", "\(browser): estensione «\(name)»", path: ed.path, details: details, score: score, target: ed.path)
                    }
                }
            }
        }
    }
}

// MARK: - Applicazioni e vulnerabilità note

enum AppChecks {
    static func run(_ ctx: ScanContext) {
        let apps = Inventory.apps()
        ctx.report.bump("app", apps.count)
        DispatchQueue.concurrentPerform(iterations: apps.count) { i in
            let a = apps[i]
            if a.bundleID == "local.supertimor.app" || a.bundleID == "local.macscan.app" { return }   // SuperTimor stesso
            let si = CodeSign.info(a.path, verify: true, deep: ctx.deep)
            if let s = si.severity {
                ctx.report.add(s, "applicazioni", "App con firma problematica: \(a.name)", path: a.path,
                               details: [si.summary], score: si.riskScore + 20, target: a.path)
            }
        }
        // Vulnerabilità (NVD/OSV) dalla cache, solo se la versione installata è ancora quella verificata.
        let installed = Dictionary(apps.map { ($0.name, $0.version) }, uniquingKeysWith: { a, _ in a })
        let kev = Set(ctx.intel.kev.map(\.cve))
        for v in ctx.intel.vulns where !v.vulns.isEmpty {
            if let cur = installed[v.subject], cur != v.version { continue }
            if v.subject == "macOS" && v.version != Inventory.macOSVersion { continue }
            let exploited = v.vulns.filter { $0.kev || kev.contains($0.id) }
            let maxScore = v.vulns.compactMap(\.score).max() ?? 0
            let sev: Severity = !exploited.isEmpty ? .high : (maxScore >= 9 ? .medium : .low)
            var details = v.vulns.sorted { ($0.score ?? 0) > ($1.score ?? 0) }.prefix(8).map {
                "\($0.id)\($0.score.map { " (CVSS \($0))" } ?? "")\($0.kev ? " — SFRUTTATA ATTIVAMENTE (CISA KEV)" : "")"
            }
            if v.vulns.count > 8 { details.append("… e altre \(v.vulns.count - 8)") }
            details.append("aggiorna \(v.subject) all'ultima versione")
            ctx.report.add(sev, "vulnerabilità", "\(v.subject) \(v.version): \(v.vulns.count) vulnerabilità note", details: details)
        }
    }
}

// MARK: - Scansione dei file

enum FileChecks {
    static let scriptExt: Set<String> = ["sh", "command", "bash", "zsh", "py", "pl", "rb", "js", "applescript", "scpt", "tool", "php", "plist"]
    static let skipDirs: Set<String> = [".git", "node_modules", ".Trash", "Caches", "__pycache__", ".build", "DerivedData"]

    static func run(_ ctx: ScanContext, roots: [URL], maxDepth: Int) {
        var files: [URL] = []
        let fm = FileManager.default
        for root in roots {
            var isDir: ObjCBool = false
            guard fm.fileExists(atPath: root.path, isDirectory: &isDir) else { continue }
            if !isDir.boolValue { files.append(root); continue }
            guard let en = fm.enumerator(at: root, includingPropertiesForKeys: [.isRegularFileKey, .isSymbolicLinkKey],
                                         options: [], errorHandler: { _, _ in true }) else { continue }
            for case let u as URL in en {
                if skipDirs.contains(u.lastPathComponent) || en.level > maxDepth { en.skipDescendants(); continue }
                if u.pathExtension == "app" && xattrNames(u.path).contains("com.apple.quarantine") { en.skipDescendants(); continue }
                let rv = try? u.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey])
                if rv?.isRegularFile == true && rv?.isSymbolicLink != true { files.append(u) }
            }
        }
        ctx.report.bump("file_analizzati", files.count)
        DispatchQueue.concurrentPerform(iterations: files.count) { i in analyzeFile(files[i], ctx) }
        yara(ctx, roots: roots)
    }

    /// Analizza un singolo file. Usato anche dal monitoraggio in tempo reale.
    static func analyzeFile(_ url: URL, _ ctx: ScanContext) {
        let path = url.path
        guard let attrs = try? FileManager.default.attributesOfItem(atPath: path),
              let size = attrs[.size] as? Int, size > 0 else { return }

        let sha = sha256File(path)
        if let sha, let name = ctx.intel.hashes[sha] {
            ctx.report.add(.high, "file", "Corrispondenza con firma nota: \(name)", path: path,
                           details: ["sha256 \(sha)"], score: 100, sha256: sha, target: path)
            return
        }

        var score = 0
        var reasons: [String] = []
        var excerpt: String?
        let xattrs = xattrNames(path)
        let fromInternet = xattrs.contains("com.apple.metadata:kMDItemWhereFroms")
        let quarantined = xattrs.contains("com.apple.quarantine")
        let recent = (attrs[.creationDate] as? Date).map { Date().timeIntervalSince($0) < 7 * 86400 } ?? false
        let loc = ctx.insideContainer ? nil : suspiciousLocation(path)

        // Nelle librerie dei pacchetti Python si cercano solo firme note (hash, YARA): il loro codice
        // e la documentazione citano spesso comandi che le euristiche considerano sospetti.
        if path.contains("/site-packages/") || path.contains("/dist-packages/") { return }

        if MachO.isMachO(path) {
            if path.contains(".app/Contents/") && !path.contains(".app/Contents/MacOS/") && !path.contains("/Resources/") { return }
            var si = CodeSign.info(path, verify: false)
            if si.apple { return }
            if si.signed && !si.adhoc {
                si = CodeSign.info(path, verify: true)
                if si.valid != false && si.notarized == true { return }   // Developer ID valido e notarizzato
            }
            let isLibrary = [".dylib", ".so", ".bundle"].contains { path.hasSuffix($0) }
            let m = MachO.analyze(path)
            // Le librerie con firma ad-hoc sono normali (pacchetti Homebrew/Python): conta solo il contenuto.
            score += (isLibrary && si.signed ? 0 : si.riskScore) + m.score - (isLibrary && !m.hasCodeSignature ? 10 : 0)
            reasons.append("eseguibile Mach-O \(si.summary)")
            reasons += m.reasons
            if loc != nil { score += 20 }
        } else if scriptExt.contains(url.pathExtension.lowercased()) || startsWithShebang(path) {
            guard let text = readText(url) else { return }
            let hits = Heuristics.match(text)
            guard !hits.isEmpty else { return }
            score += Heuristics.score(hits)
            reasons += hits.map { "\($0.description): «\($0.snippet)»" }
            reasons += iocHits(in: text, ctx.intel)
            excerpt = Heuristics.excerpt(text, around: hits)
        } else {
            return
        }

        if let loc { reasons.append(loc) }
        if (fromInternet || quarantined) && !ctx.insideContainer { reasons += DownloadOrigin.of(path).details }
        if fromInternet && !quarantined && !ctx.insideContainer { score += 25; reasons.append("scaricato da internet ma la quarantena è stata rimossa") }
        if recent && score >= 30 && !ctx.insideContainer { score += 10; reasons.append("creato negli ultimi 7 giorni") }

        if let s = Severity.fromScore(score) {
            ctx.report.add(s, "file", "File sospetto: \(url.lastPathComponent)", path: path, details: reasons,
                           score: score, sha256: sha, excerpt: excerpt, target: path)
        }
    }

    /// File di questo programma (regole, cache, app): contengono per forza le stringhe che cercano le regole.
    static func isOwnFile(_ path: String) -> Bool {
        if path.hasPrefix(Paths.cacheDir.path + "/") || path.hasPrefix(Paths.configDir.path + "/") { return true }
        if let exe = Bundle.main.executablePath, path == exe || path == (exe as NSString).resolvingSymlinksInPath { return true }
        return path.contains("/SuperTimor.app/") || path.contains("/MacScan.app/")
            || path.hasSuffix(".yar") || path.hasSuffix(".yara")
    }

    static func startsWithShebang(_ path: String) -> Bool {
        guard let fh = FileHandle(forReadingAtPath: path) else { return false }
        defer { try? fh.close() }
        return fh.readData(ofLength: 2) == Data("#!".utf8)
    }

    /// Regole YARA: quelle di XProtect di Apple (sul disco) e quelle scaricate con `supertimor update`.
    static func yara(_ ctx: ScanContext, roots: [URL]) {
        let which = sh(["which", "yara"]).out.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !which.isEmpty else { ctx.report.note("YARA non installato: `brew install yara` per usare anche le regole YARA"); return }
        var groups: [(String, [String])] = [("integrata", [BuiltinRules.install()])]
        let xp = "/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Resources/XProtect.yara"
        if FileManager.default.fileExists(atPath: xp) { groups.append(("XProtect (Apple)", [xp])) }
        let elastic = ((try? FileManager.default.contentsOfDirectory(atPath: IntelDB.yaraDir.path)) ?? [])
            .filter { $0.hasSuffix(".yar") }.sorted().map { IntelDB.yaraDir.appendingPathComponent($0).path }
        if !elastic.isEmpty { groups.append(("Elastic", elastic)) }
        var failed = 0
        var rulesUsed = 0
        let remoteDesc = BuiltinRules.remoteDescriptions()
        for (src, files) in groups {
            for root in roots where FileManager.default.fileExists(atPath: root.path) {
                // yara 4.x accetta più file di regole in un'unica esecuzione.
                let o = sh([which, "-r", "-w", "-N"] + files + [root.path], timeout: 1800)
                if o.code != 0 && o.out.isEmpty { failed += 1; ctx.report.note("YARA \(src) su \(tildePath(root.path)): \(o.err.split(separator: "\n").first ?? "errore")"); continue }
                for line in o.out.split(separator: "\n") {
                    let parts = line.split(separator: " ", maxSplits: 1)
                    guard parts.count == 2 else { continue }
                    let target = String(parts[1]), rule = String(parts[0])
                    if isOwnFile(target) { continue }
                    var details: [String] = []
                    if src == "integrata", let d = BuiltinRules.describe(rule) ?? remoteDesc[rule] { details.append(d) }
                    if !ctx.insideContainer { details += DownloadOrigin.of(target).details }
                    ctx.report.add(.high, "yara", "Regola YARA \(src): \(rule)", path: target, details: details,
                                   score: 90, sha256: sha256File(target), target: target)
                }
            }
            rulesUsed += files.count
        }
        ctx.report.bump("file_regole_yara", rulesUsed)
    }
}
