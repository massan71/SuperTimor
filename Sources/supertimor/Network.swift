import Foundation

// MARK: - Connessioni attive

struct Connection { let pid: Int; let cmd: String; let exe: String; let localPort: Int; let remoteIP: String; let remotePort: Int }

enum Connections {
    /// Connessioni TCP stabilite verso indirizzi pubblici.
    static func established() -> [Connection] {
        let procs = ProcessChecks.list()
        let o = sh(["lsof", "-nP", "-iTCP", "-sTCP:ESTABLISHED", "-F", "pcn"], timeout: 60).out
        var out: [Connection] = []
        var pid = 0, cmd = ""
        for line in o.split(separator: "\n") {
            guard let t = line.first else { continue }
            let v = String(line.dropFirst())
            switch t {
            case "p": pid = Int(v) ?? 0
            case "c": cmd = v
            case "n":
                let parts = v.components(separatedBy: "->")
                guard parts.count == 2, let (_, lp) = split(parts[0]), let (rip, rp) = split(parts[1]), isPublic(rip) else { continue }
                out.append(Connection(pid: pid, cmd: cmd, exe: procs[pid]?.exe ?? cmd, localPort: lp, remoteIP: rip, remotePort: rp))
            default: break
            }
        }
        return out
    }

    static func split(_ s: String) -> (String, Int)? {
        if s.hasPrefix("["), let close = s.firstIndex(of: "]") {
            let ip = String(s[s.index(after: s.startIndex)..<close])
            return Int(s[s.index(close, offsetBy: 2)...]).map { (ip, $0) }
        }
        guard let c = s.lastIndex(of: ":") else { return nil }
        return Int(s[s.index(after: c)...]).map { (String(s[..<c]), $0) }
    }

    static func isPublic(_ ip: String) -> Bool {
        if ip.contains(":") {
            let l = ip.lowercased()
            return !(l == "::1" || l.hasPrefix("fe80") || l.hasPrefix("fc") || l.hasPrefix("fd"))
        }
        let o = ip.split(separator: ".").compactMap { Int($0) }
        guard o.count == 4 else { return false }
        switch (o[0], o[1]) {
        case (10, _), (127, _), (0, _), (169, 254), (192, 168): return false
        case (172, 16...31), (100, 64...127): return false
        case (224...255, _): return false
        default: return true
        }
    }

    /// Programmi di cui fidarsi per le connessioni: di sistema, firmati da Apple o Developer ID notarizzati.
    static func trusted(_ exe: String) -> Bool {
        if !exe.hasPrefix("/") { return true }
        if exe.hasPrefix("/System/") || exe.hasPrefix("/usr/") && !exe.hasPrefix("/usr/local/") || exe.hasPrefix("/sbin/") { return true }
        let si = CodeSign.info(exe, verify: false)
        if si.apple { return true }
        if si.signed && !si.adhoc && si.authority?.hasPrefix("Developer ID") == true {
            return CodeSign.info(exe, verify: true).notarized == true
        }
        return si.signed && !si.adhoc && si.team != nil && (si.authority?.hasPrefix("Apple Development") == false)
    }

    /// Scansione: programmi senza firma (o con firma ad-hoc) che comunicano con internet.
    static func run(_ ctx: ScanContext) {
        var seen = Set<String>()
        for c in established() where seen.insert(c.exe).inserted {
            guard c.exe.hasPrefix("/"), !trusted(c.exe) else { continue }
            // Programmi installati da Homebrew o compilati da te: firma ad-hoc normale.
            if c.exe.hasPrefix("/opt/homebrew/") || c.exe.hasPrefix("/usr/local/Cellar/") || c.exe.contains("/.build/")
                || c.exe.contains("/DerivedData/") { continue }
            let si = CodeSign.info(c.exe, verify: false)
            var score = !si.signed ? 35 : si.adhoc ? 25 : 20
            var details = ["\(c.cmd) (PID \(c.pid)) → \(c.remoteIP):\(c.remotePort)", "programma \(si.summary)"]
            if let ioc = ctx.intel.ips[c.remoteIP] { score += 70; details.append(ioc) }
            if let loc = suspiciousLocation(c.exe) { score += 20; details.append(loc) }
            if let s = Severity.fromScore(score) {
                ctx.report.add(s, "rete", "Programma senza firma affidabile collegato a internet: \((c.exe as NSString).lastPathComponent)",
                               path: c.exe, details: details, score: score, pids: [c.pid], target: c.exe)
            }
        }
    }
}

// MARK: - Beaconing

/// Riconosce i contatti ripetuti verso lo stesso server (il «battito» con cui il malware chiede ordini):
/// lo stesso programma si ricollega più volte allo stesso indirizzo, con connessioni nuove ogni volta.
final class BeaconTracker {
    private var samples: [String: [(date: Date, localPort: Int)]] = [:]
    private var reported = Set<String>()

    func sample(_ ctx: ScanContext) {
        let now = Date()
        for c in Connections.established() where c.exe.hasPrefix("/") && !Connections.trusted(c.exe) {
            let key = "\(c.exe)|\(c.remoteIP):\(c.remotePort)"
            var s = samples[key, default: []].filter { now.timeIntervalSince($0.date) < 2 * 3600 }
            s.append((now, c.localPort))
            samples[key] = s
            let ports = Set(s.map(\.localPort))
            let span = now.timeIntervalSince(s.first!.date)
            // Almeno 5 campioni in 20 minuti con 4 connessioni diverse: si riconnette con regolarità.
            guard s.count >= 5, span >= 20 * 60, ports.count >= 4, reported.insert(key).inserted else { continue }
            var score = 50
            var details = ["\(c.cmd) si è ricollegato \(ports.count) volte a \(c.remoteIP):\(c.remotePort) in \(Int(span / 60)) minuti",
                           "programma \(CodeSign.info(c.exe, verify: false).summary)"]
            if let ioc = ctx.intel.ips[c.remoteIP] { score += 50; details.append(ioc) }
            ctx.report.add(Severity.fromScore(score) ?? .medium, "rete", "Contatti ricorrenti verso un server: \((c.exe as NSString).lastPathComponent)",
                           path: c.exe, details: details, score: min(score, 100), pids: [c.pid], target: c.exe)
        }
        samples = samples.filter { !$0.value.isEmpty && now.timeIntervalSince($0.value.last!.date) < 2 * 3600 }
    }
}

// MARK: - Età dei domini (RDAP)

/// Data di registrazione di un dominio tramite RDAP (rdap.org). I domini registrati da pochi giorni
/// sono tipici delle campagne di malware. Si invia solo il nome del dominio; risultati in cache per 30 giorni.
enum DomainAge {
    private static let lock = NSLock()
    private static var cache: [String: String]?
    static var file: URL { Paths.cacheDir.appendingPathComponent("rdap.json") }

    static func registrable(_ host: String) -> String {
        let l = host.lowercased().split(separator: ".").map(String.init)
        guard l.count > 2 else { return l.joined(separator: ".") }
        let sld = l[l.count - 2]
        if l.last!.count == 2, ["co", "com", "org", "net", "gov", "ac", "edu"].contains(sld) { return l.suffix(3).joined(separator: ".") }
        return l.suffix(2).joined(separator: ".")
    }

    /// Giorni dalla registrazione, nil se sconosciuto o fonte disattivata.
    static func days(_ host: String) -> Int? {
        guard Config.load().enabled("rdap"), host.contains("."),
              host.range(of: #"^\d{1,3}(\.\d{1,3}){3}$"#, options: .regularExpression) == nil else { return nil }
        let d = registrable(host)
        lock.lock()
        if cache == nil { cache = (try? Data(contentsOf: file)).flatMap { try? JSONDecoder().decode([String: String].self, from: $0) } ?? [:] }
        let cached = cache?[d]
        lock.unlock()
        let iso = ISO8601DateFormatter()
        var value = cached
        if value == nil || value!.hasPrefix("?") && (iso.date(from: String(value!.dropFirst())).map { Date().timeIntervalSince($0) > 7 * 86400 } ?? true) {
            let r = http("https://rdap.org/domain/\(d)", headers: ["Accept": "application/rdap+json"], timeout: 10)
            var reg: String?
            if r.status == 200, let j = jsonObject(r.data) as? [String: Any], let events = j["events"] as? [[String: Any]] {
                reg = events.first { ($0["eventAction"] as? String) == "registration" }?["eventDate"] as? String
            }
            value = reg ?? "?" + iso.string(from: Date())
            lock.lock(); cache?[d] = value
            if let data = try? JSONEncoder().encode(cache) { Paths.ensure(Paths.cacheDir); try? data.write(to: file) }
            lock.unlock()
        }
        guard let v = value, !v.hasPrefix("?") else { return nil }
        let f = ISO8601DateFormatter(); f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        guard let date = iso.date(from: v) ?? f.date(from: v) else { return nil }
        return Int(Date().timeIntervalSince(date) / 86400)
    }

    /// Motivo e punteggio se il dominio è nuovo.
    static func assess(_ host: String) -> (Int, String)? {
        guard let n = days(host) else { return nil }
        if n < 30 { return (35, "il dominio \(registrable(host)) è stato registrato solo \(n) giorni fa") }
        if n < 90 { return (15, "il dominio \(registrable(host)) è stato registrato \(n) giorni fa") }
        return nil
    }
}
