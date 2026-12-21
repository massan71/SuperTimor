import Foundation

// MARK: - Severità e risultati

enum Severity: Int, Codable, Comparable, CaseIterable {
    case info = 0, low, medium, high

    static func < (a: Severity, b: Severity) -> Bool { a.rawValue < b.rawValue }

    var label: String {
        switch self {
        case .info: return "INFO"
        case .low: return "BASSO"
        case .medium: return "MEDIO"
        case .high: return "ALTO"
        }
    }

    var color: String {
        switch self {
        case .info: return "\u{1B}[2m"
        case .low: return "\u{1B}[36m"
        case .medium: return "\u{1B}[33m"
        case .high: return "\u{1B}[1;31m"
        }
    }

    init?(name: String) {
        switch name.lowercased() {
        case "info": self = .info
        case "low", "basso": self = .low
        case "medium", "medio": self = .medium
        case "high", "alto": self = .high
        default: return nil
        }
    }

    /// Converte un punteggio euristico (0-100+) in severità.
    static func fromScore(_ s: Int) -> Severity? {
        if s >= 70 { return .high }
        if s >= 40 { return .medium }
        if s >= 20 { return .low }
        return nil
    }
}

struct Finding: Codable {
    var id: String
    var severity: Severity
    var category: String
    var title: String
    var path: String
    var details: [String]
    var score: Int?
    var sha256: String?
    /// Estratto di testo (comando o porzione di script) utile per l'analisi AI.
    var excerpt: String?
    var ai: AIVerdict?
    var isNew: Bool?
    /// Elementi su cui può agire il comando `remove`.
    var pids: [Int]?
    var plist: String?
    var target: String?
    var correlated: [String]?

    /// Chiave stabile usata dalla baseline per riconoscere lo stesso elemento tra due scansioni.
    var baselineKey: String { "\(category)|\(title)|\(path)" }
}

final class Report {
    private let lock = NSLock()
    private(set) var findings: [Finding] = []
    private(set) var notes: [String] = []
    private(set) var stats: [String: Int] = [:]

    func add(_ sev: Severity, _ category: String, _ title: String, path: String = "",
             details: [String] = [], score: Int? = nil, sha256: String? = nil, excerpt: String? = nil,
             pids: [Int]? = nil, plist: String? = nil, target: String? = nil) {
        lock.lock(); defer { lock.unlock() }
        let f = Finding(id: "F\(findings.count + 1)", severity: sev, category: category, title: title,
                        path: path, details: details, score: score, sha256: sha256,
                        excerpt: excerpt.map { String($0.prefix(1500)) },
                        pids: pids, plist: plist, target: target)
        findings.append(f)
    }

    func note(_ s: String) { lock.lock(); notes.append(s); lock.unlock() }

    /// Ricarica un report salvato (usato dal comando `analyze`).
    func restore(findings: [Finding], notes: [String], stats: [String: Int]) {
        lock.lock(); self.findings = findings; self.notes = notes; self.stats = stats; lock.unlock()
    }
    func bump(_ key: String, _ n: Int = 1) { lock.lock(); stats[key, default: 0] += n; lock.unlock() }

    func update(_ body: (inout [Finding]) -> Void) { lock.lock(); body(&findings); lock.unlock() }

    var worst: Severity { findings.map(\.severity).max() ?? .info }
}

// MARK: - Percorsi e configurazione

enum Paths {
    static let home = FileManager.default.homeDirectoryForCurrentUser
    static let configDir = home.appendingPathComponent(".config/supertimor")
    static let configFile = configDir.appendingPathComponent("config.json")
    static let cacheDir = home.appendingPathComponent("Library/Caches/supertimor")
    static let baselineFile = configDir.appendingPathComponent("baseline.json")

    static func ensure(_ url: URL) {
        try? FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
    }
}

struct Config: Codable {
    var abusech_auth_key: String?
    var virustotal_api_key: String?
    var otx_api_key: String?
    var nvd_api_key: String?
    /// Chiave dell'API di Claude (in alternativa a `ant auth login` o ANTHROPIC_API_KEY).
    var anthropic_api_key: String?
    var ai_model: String?
    /// "claude" (default) oppure "ollama".
    var ai_provider: String?
    var ollama_host: String?
    /// Tag di MalwareBazaar da scaricare.
    var malwarebazaar_tags: [String]?
    /// Fonti disattivate (es. ["nvd", "osv"]).
    var disabled_sources: [String]?
    /// Il monitoraggio sposta da solo in quarantena i download ad alto rischio (predefinito: no).
    var auto_quarantine: Bool?

    static func load() -> Config {
        var c = (try? Data(contentsOf: Paths.configFile)).flatMap { try? JSONDecoder().decode(Config.self, from: $0) } ?? Config()
        let env = ProcessInfo.processInfo.environment
        if let v = env["ABUSECH_AUTH_KEY"], !v.isEmpty { c.abusech_auth_key = v }
        if let v = env["VT_API_KEY"], !v.isEmpty { c.virustotal_api_key = v }
        if let v = env["OTX_API_KEY"], !v.isEmpty { c.otx_api_key = v }
        if let v = env["NVD_API_KEY"], !v.isEmpty { c.nvd_api_key = v }
        if let v = env["OLLAMA_HOST"], !v.isEmpty { c.ollama_host = v.hasPrefix("http") ? v : "http://\(v)" }
        return c
    }

    func enabled(_ source: String) -> Bool { !(disabled_sources ?? []).contains(source) }

    static let template = """
    {
      "abusech_auth_key": "",
      "virustotal_api_key": "",
      "otx_api_key": "",
      "nvd_api_key": "",
      "anthropic_api_key": "",
      "ai_provider": "claude",
      "ai_model": "",
      "ollama_host": "http://localhost:11434",
      "malwarebazaar_tags": ["macOS", "AMOS", "AtomicStealer", "Poseidon", "Banshee", "Cthulhu", "MacSync", "Odyssey"],
      "disabled_sources": [],
      "auto_quarantine": false
    }
    """
}

// MARK: - Esecuzione comandi

private final class DataBox { var data = Data() }

@discardableResult
func sh(_ args: [String], timeout: TimeInterval = 30) -> (code: Int32, out: String, err: String) {
    let p = Process()
    p.executableURL = URL(fileURLWithPath: "/usr/bin/env")
    p.arguments = args
    let outPipe = Pipe(), errPipe = Pipe()
    p.standardOutput = outPipe
    p.standardError = errPipe
    p.standardInput = FileHandle.nullDevice
    let o = DataBox(), e = DataBox()
    let g = DispatchGroup()
    do { try p.run() } catch { return (127, "", "\(args.first ?? ""): \(error.localizedDescription)") }
    g.enter(); DispatchQueue.global().async { o.data = outPipe.fileHandleForReading.readDataToEndOfFile(); g.leave() }
    g.enter(); DispatchQueue.global().async { e.data = errPipe.fileHandleForReading.readDataToEndOfFile(); g.leave() }
    let killer = DispatchWorkItem { if p.isRunning { p.terminate() } }
    DispatchQueue.global().asyncAfter(deadline: .now() + timeout, execute: killer)
    p.waitUntilExit()
    killer.cancel()
    g.wait()
    return (p.terminationStatus,
            String(decoding: o.data, as: UTF8.self),
            String(decoding: e.data, as: UTF8.self))
}

// MARK: - Utilità

let suspiciousDirs = ["/tmp/", "/private/tmp/", "/var/tmp/", "/private/var/tmp/",
                      "/Users/Shared/", "/var/folders/", "/private/var/folders/"]

/// Restituisce una descrizione se il percorso si trova in una posizione tipica del malware.
func suspiciousLocation(_ path: String) -> String? {
    for d in suspiciousDirs where path.hasPrefix(d) {
        return "si trova in una cartella temporanea o condivisa (\(d.dropLast()))"
    }
    let comps = (path as NSString).pathComponents
    for c in comps.dropFirst().dropLast() where c.hasPrefix(".") && c != "." && c != ".." {
        return "si trova in una cartella nascosta (\(c))"
    }
    if (path as NSString).lastPathComponent.hasPrefix(".") { return "è un file nascosto" }
    return nil
}

func readText(_ url: URL, max: Int = 2 * 1024 * 1024) -> String? {
    guard let attrs = try? FileManager.default.attributesOfItem(atPath: url.path),
          let size = attrs[.size] as? Int, size <= max,
          let data = try? Data(contentsOf: url) else { return nil }
    if data.starts(with: Array("bplist".utf8)) {
        if let obj = try? PropertyListSerialization.propertyList(from: data, format: nil),
           let json = try? JSONSerialization.data(withJSONObject: sanitizeForJSON(obj)) {
            return String(decoding: json, as: UTF8.self)
        }
        return nil
    }
    if data.prefix(4096).contains(0) { return nil }
    return String(decoding: data, as: UTF8.self)
}

func sanitizeForJSON(_ v: Any) -> Any {
    switch v {
    case let d as [String: Any]: return d.mapValues(sanitizeForJSON)
    case let a as [Any]: return a.map(sanitizeForJSON)
    case let s as String: return s
    case let n as NSNumber: return n
    case let dt as Date: return ISO8601DateFormatter().string(from: dt)
    case let data as Data: return "<\(data.count) byte>"
    default: return String(describing: v)
    }
}

func loadPlist(_ url: URL) -> [String: Any]? {
    guard let data = try? Data(contentsOf: url) else { return nil }
    return (try? PropertyListSerialization.propertyList(from: data, format: nil)) as? [String: Any]
}

func tildePath(_ p: String) -> String {
    let h = Paths.home.path
    return p.hasPrefix(h) ? "~" + p.dropFirst(h.count) : p
}

func xattrNames(_ path: String) -> [String] {
    let size = listxattr(path, nil, 0, XATTR_NOFOLLOW)
    guard size > 0 else { return [] }
    var buf = [CChar](repeating: 0, count: size)
    guard listxattr(path, &buf, size, XATTR_NOFOLLOW) > 0 else { return [] }
    return buf.split(separator: 0).map { String(cString: Array($0) + [0]) }
}

func isoNow() -> String { ISO8601DateFormatter().string(from: Date()) }

func log(_ s: String) {
    FileHandle.standardError.write(("→ " + s + "\n").data(using: .utf8)!)
}
