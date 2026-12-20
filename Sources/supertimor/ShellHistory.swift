import Foundation

/// Comandi eseguiti nel Terminale: le truffe «ClickFix» e «incolla questo comando» fanno eseguire all'utente
/// stesso lo scaricamento del malware. Si leggono le cronologie di zsh, bash e fish.
/// Limite: zsh e bash scrivono la cronologia quando la finestra del Terminale si chiude (salvo opzioni come
/// INC_APPEND_HISTORY o SHARE_HISTORY), quindi un comando può comparire con qualche ritardo.
enum ShellHistory {
    struct Command { let text: String; let date: Date?; let file: String }

    static var files: [URL] {
        let h = Paths.home
        return [".zsh_history", ".bash_history", ".local/share/fish/fish_history", ".sh_history"]
            .map { h.appendingPathComponent($0) }
            .filter { FileManager.default.fileExists(atPath: $0.path) }
            + sessionFiles()
    }

    /// Cronologie per sessione del Terminale di macOS (~/.zsh_sessions/*.history).
    static func sessionFiles() -> [URL] {
        let d = Paths.home.appendingPathComponent(".zsh_sessions")
        return ((try? FileManager.default.contentsOfDirectory(at: d, includingPropertiesForKeys: nil)) ?? [])
            .filter { $0.pathExtension == "history" || $0.pathExtension == "historynew" }
    }

    /// Legge i comandi di un file di cronologia, a partire da un certo byte (per il monitoraggio).
    static func read(_ url: URL, from offset: UInt64 = 0) -> (commands: [Command], end: UInt64) {
        guard let fh = try? FileHandle(forReadingFrom: url) else { return ([], offset) }
        defer { try? fh.close() }
        let end = (try? fh.seekToEnd()) ?? 0
        let start = offset <= end ? offset : 0
        try? fh.seek(toOffset: start)
        let data = (try? fh.readToEnd()) ?? Data()
        // La cronologia di zsh può contenere byte «metafied» non UTF-8: si sostituiscono.
        let text = String(decoding: data, as: UTF8.self)
        var out: [Command] = []
        var pendingDate: Date?
        var multiline = ""
        for raw in text.split(separator: "\n", omittingEmptySubsequences: false) {
            var line = String(raw)
            if !multiline.isEmpty { line = multiline + "\n" + line; multiline = "" }
            if line.hasSuffix("\\") { multiline = String(line.dropLast()); continue }
            var date: Date?
            // zsh con EXTENDED_HISTORY: ": 1700000000:0;comando"
            if line.hasPrefix(": "), let semi = line.firstIndex(of: ";") {
                let ts = line.dropFirst(2).split(separator: ":").first.flatMap { Double($0) }
                date = ts.map { Date(timeIntervalSince1970: $0) }
                line = String(line[line.index(after: semi)...])
            }
            // fish: "- cmd: comando" seguito da "  when: 1700000000"
            if line.hasPrefix("- cmd: ") { line = String(line.dropFirst(7)) }
            else if line.hasPrefix("  when: ") {
                if let t = Double(line.dropFirst(8)), let last = out.popLast() {
                    out.append(Command(text: last.text, date: Date(timeIntervalSince1970: t), file: last.file))
                }
                continue
            } else if line.hasPrefix("  paths:") || line.hasPrefix("    - ") { continue }
            // bash con HISTTIMEFORMAT: "#1700000000"
            if line.hasPrefix("#"), let t = Double(line.dropFirst()) { pendingDate = Date(timeIntervalSince1970: t); continue }
            let cmd = line.trimmingCharacters(in: .whitespaces)
            guard !cmd.isEmpty else { continue }
            out.append(Command(text: cmd, date: date ?? pendingDate, file: url.path))
            pendingDate = nil
        }
        return (out, end)
    }

    /// Installatori ufficiali che si usano davvero con «curl | sh».
    static let trustedInstallers = [
        "raw.githubusercontent.com/Homebrew/", "brew.sh", "sh.rustup.rs", "astral.sh/", "bun.sh/install", "deno.land/install",
        "ollama.com/install.sh", "claude.ai/install.sh", "raw.githubusercontent.com/nvm-sh/", "raw.githubusercontent.com/ohmyzsh/",
        "install.python-poetry.org", "pyenv.run", "get.sdkman.io", "fnm.vercel.app", "starship.rs/install.sh", "tailscale.com/install.sh",
        "get.docker.com", "cli.github.com", "sh.vector.dev", "get.pnpm.io", "volta.sh", "mise.run", "rye.astral.sh", "nixos.org/nix/install",
        "install.determinate.systems", "pkgx.sh", "atuin.sh", "zerotier.com/install.sh", "opencode.ai/install", "cursor.com/install",
    ]

    struct Pattern { let rx: NSRegularExpression; let score: Int; let what: String }
    static func p(_ s: String, _ score: Int, _ what: String) -> Pattern {
        Pattern(rx: try! NSRegularExpression(pattern: s, options: [.caseInsensitive]), score: score, what: what)
    }
    static let patterns: [Pattern] = [
        p(#"\b(curl|wget)\b[^|;&]*\|\s*(sudo\s+)?(/bin/|/usr/bin/(env\s+)?)?(ba|z|da|k)?sh\b"#, 40, "scarica uno script da internet e lo esegue subito (curl | sh)"),
        p(#"\b(curl|wget)\b[^|;&]*\|\s*(sudo\s+)?(python3?|perl|ruby|node|osascript)\b(?!\s+-[ce]\b)"#, 45, "scarica codice da internet e lo esegue subito"),
        p(#"base64\s+(-d|--decode|-D)\b[^;&]*\|\s*(sudo\s+)?(ba|z|da)?sh\b"#, 70, "esegue un comando nascosto in base64"),
        p(#"base64\s+(-d|--decode|-D)\b[^;&]*\|\s*osascript"#, 75, "esegue un AppleScript nascosto in base64"),
        p(#"\becho\s+['"]?[A-Za-z0-9+/=]{80,}['"]?\s*\|\s*base64"#, 50, "decodifica un lungo testo in base64"),
        p(#"osascript\b.*display dialog.*hidden answer"#, 80, "finta richiesta di password con AppleScript"),
        p(#"\bdscl\s+(\.|/Local/Default)\s+-?authonly\b"#, 60, "verifica la password dell'utente (tecnica degli stealer)"),
        p(#"/dev/tcp/"#, 80, "apre una connessione di rete diretta dalla shell (reverse shell)"),
        p(#"\b(curl|wget)\b[^;&|]*-[a-zA-Z]*o\s*\S*(/tmp/|/private/tmp/|\$TMPDIR|/Users/Shared/)[^;&|]*[;&|]+.*\bchmod\s+\+?[0-7x]+"#, 55, "scarica un programma in una cartella temporanea e lo rende eseguibile"),
        p(#"\bxattr\s+-[a-z]*[cd][a-z]*\b"#, 20, "toglie la quarantena di Gatekeeper a un file"),
        p(#"\bspctl\s+--(master|global)-disable"#, 50, "disattiva Gatekeeper"),
        p(#"\bcsrutil\s+disable"#, 30, "disattiva la protezione dell'integrità di sistema (SIP)"),
        p(#"\bsecurity\s+(dump-keychain|find-generic-password\s+.*-w)"#, 25, "legge password dal portachiavi"),
        p(#"\blaunchctl\s+(load|bootstrap)\b.*(/tmp/|/Users/Shared/|/\.)"#, 40, "avvia un servizio da una cartella temporanea o nascosta"),
        p(#"\bnohup\b.*(/tmp/|/Users/Shared/|\$TMPDIR).*&\s*$"#, 35, "lancia in background un programma da una cartella temporanea"),
    ]

    /// Analizza un comando e restituisce punteggio e motivi (vuoto se innocuo).
    static func assess(_ cmd: String, _ intel: IntelDB) -> (score: Int, reasons: [String]) {
        let range = NSRange(cmd.startIndex..., in: cmd)
        var hits = patterns.filter { $0.rx.firstMatch(in: cmd, range: range) != nil }
        guard !hits.isEmpty || !intel.domains.isEmpty || !intel.ips.isEmpty else { return (0, []) }
        let hosts = Set(NetworkChecks.extractHosts(cmd))
        // «curl | sh» da un installatore ufficiale noto: normale.
        if trustedInstallers.contains(where: { cmd.contains($0) }) {
            hits.removeAll { $0.score <= 45 }
        }
        var score = (hits.map(\.score).max() ?? 0) + max(0, hits.count - 1) * 10
        var reasons = hits.map(\.what)
        for h in hosts {
            if let d = intel.domains[h] ?? intel.ips[h] { score += 70; reasons.append("contatta \(h): \(d)") }
        }
        if score >= 20 {
            for h in hosts where !trustedInstallers.contains(where: { $0.hasPrefix(h) || $0.contains(h) }) {
                if let (s, r) = DomainAge.assess(h) { score += s; reasons.append(r) }
            }
        }
        let ips = hosts.filter { $0.range(of: #"^\d{1,3}(\.\d{1,3}){3}$"#, options: .regularExpression) != nil }
        // Tutto verso la rete di casa o dell'ufficio (router, NAS, controller): non è un download da internet.
        if !ips.isEmpty, ips.count == hosts.count, ips.allSatisfy({ !Connections.isPublic($0) }) {
            return (0, [])
        }
        // Definire una funzione nel Terminale non la esegue.
        if cmd.range(of: #"^\s*(function\s+[\w-]+|[\w-]+\s*\(\))\s*\{?"#, options: .regularExpression) != nil, score < 50 {
            return (0, [])
        }
        if !hits.isEmpty, ips.contains(where: Connections.isPublic) {
            score += 20; reasons.append("scarica da un indirizzo IP invece che da un sito con nome")
        }
        return (score, reasons)
    }

    /// Scansione: tutte le cronologie, i comandi degli ultimi 90 giorni (tutti con --deep).
    static func run(_ ctx: ScanContext) {
        var count = 0
        var seen = Set<String>()
        for f in files {
            for c in read(f).commands {
                count += 1
                if !ctx.deep, let d = c.date, Date().timeIntervalSince(d) > 90 * 86400 { continue }
                guard seen.insert(c.text).inserted else { continue }
                report(c, ctx, live: false)
            }
        }
        ctx.report.bump("comandi_terminale", count)
    }

    static func report(_ c: Command, _ ctx: ScanContext, live: Bool) {
        let a = assess(c.text, ctx.intel)
        guard let sev = Severity.fromScore(a.score) else { return }
        var details = a.reasons
        details.append("comando: \(String(c.text.prefix(400)))")
        if let d = c.date { details.append("eseguito il \(DateFormatter.localizedString(from: d, dateStyle: .medium, timeStyle: .short))") }
        details.append("se non l'hai scritto tu (es. copiato da una pagina «verifica di essere umano» o da istruzioni di installazione sospette), considera il Mac compromesso: cambia le password da un altro dispositivo")
        ctx.report.add(sev, "terminale", "Comando sospetto nel Terminale: \(a.reasons.first ?? "")", path: c.file,
                       details: details, score: min(a.score, 100), excerpt: String(c.text.prefix(1500)))
    }
}
