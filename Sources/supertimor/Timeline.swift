import Foundation

/// Cronologia locale degli eventi sospetti rilevati dal monitoraggio. Presi uno per uno possono sembrare
/// innocui; in sequenza (entrata → esecuzione → persistenza → contatto con un server) sono il disegno
/// tipico di un'infezione e diventano un'unica minaccia ad alto rischio.
enum Timeline {
    enum Kind: String, Codable {
        case download, shellCommand, execution, quarantineRemoved, persistence, network, beacon, integrity, privacy

        /// Fase dell'attacco a cui appartiene l'evento.
        var stage: Stage {
            switch self {
            case .download, .shellCommand: return .entry
            case .execution, .quarantineRemoved: return .execution
            case .persistence, .privacy: return .persistence
            case .network, .beacon: return .command
            case .integrity: return .execution
            }
        }
        var label: String {
            switch self {
            case .download: return "download"
            case .shellCommand: return "comando nel Terminale"
            case .execution: return "nuovo programma o script"
            case .quarantineRemoved: return "quarantena rimossa"
            case .persistence: return "avvio automatico"
            case .network: return "connessione di rete"
            case .beacon: return "contatti ripetuti con un server"
            case .integrity: return "file modificato"
            case .privacy: return "permesso privacy"
            }
        }
    }
    enum Stage: String { case entry = "entrata", execution = "esecuzione", persistence = "persistenza", command = "comando e controllo" }

    struct Event: Codable {
        var date: Date
        var kind: Kind
        var path: String
        var detail: String
        var score: Int
        init(kind: Kind, path: String, detail: String, score: Int, date: Date? = nil) {
            self.kind = kind; self.path = path; self.detail = detail; self.score = score; self.date = date ?? Date()
        }
    }

    static var file: URL { Paths.cacheDir.appendingPathComponent("timeline.jsonl") }
    static let window: TimeInterval = 3 * 3600
    private static let lock = NSLock()

    static func record(_ e: Event) {
        lock.lock(); defer { lock.unlock() }
        Paths.ensure(Paths.cacheDir)
        let enc = JSONEncoder(); enc.dateEncodingStrategy = .iso8601
        guard var line = try? enc.encode(e) else { return }
        line.append(0x0a)
        if let fh = try? FileHandle(forWritingTo: file) {
            fh.seekToEndOfFile(); fh.write(line); try? fh.close()
        } else {
            try? line.write(to: file)
        }
        prune()
    }

    static func load(since: Date) -> [Event] {
        guard let text = try? String(contentsOf: file, encoding: .utf8) else { return [] }
        let dec = JSONDecoder(); dec.dateDecodingStrategy = .iso8601
        return text.split(separator: "\n").compactMap { try? dec.decode(Event.self, from: Data($0.utf8)) }
            .filter { $0.date >= since }.sorted { $0.date < $1.date }
    }

    /// Tiene solo gli ultimi 30 giorni.
    private static func prune() {
        guard let a = try? FileManager.default.attributesOfItem(atPath: file.path), (a[.size] as? Int ?? 0) > 2_000_000 else { return }
        let keep = load(since: Date().addingTimeInterval(-30 * 86400))
        let enc = JSONEncoder(); enc.dateEncodingStrategy = .iso8601
        let data = keep.compactMap { try? enc.encode($0) }.reduce(into: Data()) { $0.append($1); $0.append(0x0a) }
        try? data.write(to: file, options: .atomic)
    }

    /// Evento della cronologia corrispondente a un risultato (nil se non rilevante).
    static func event(for f: Finding) -> Event? {
        let kind: Kind
        switch f.category {
        case "download": kind = .download
        case "terminale": kind = .shellCommand
        case "file", "yara", "app": kind = f.details.contains { $0.contains("quarantena è stata rimossa") } ? .quarantineRemoved : .execution
        case "persistenza": kind = .persistence
        case "rete": kind = f.title.contains("ricorrent") ? .beacon : .network
        case "integrità": kind = .integrity
        case "privacy": kind = .privacy
        default: return nil
        }
        return Event(kind: kind, path: f.path, detail: f.title, score: f.score ?? 0)
    }

    struct Chain { let events: [Event]; let stages: [Stage] }

    /// Cerca sequenze di eventi in fasi diverse dell'attacco entro 3 ore, partendo da un'«entrata»
    /// (download o comando incollato). Servono almeno 3 fasi diverse, oppure 2 se il punteggio complessivo è alto.
    static func chains(in events: [Event]) -> [Chain] {
        var out: [Chain] = []
        var used = Set<Int>()
        for (i, start) in events.enumerated() where start.kind.stage == .entry && !used.contains(i) {
            var members = [start]
            var idx = [i]
            for (j, e) in events.enumerated() where j > i && e.date.timeIntervalSince(start.date) <= window && e.kind.stage != .entry {
                members.append(e); idx.append(j)
            }
            let stages = Set(members.map { $0.kind.stage })
            let total = members.map(\.score).reduce(0, +)
            if stages.count >= 3 || (stages.count == 2 && total >= 100) {
                out.append(Chain(events: members, stages: [Stage.entry, .execution, .persistence, .command].filter(stages.contains)))
                used.formUnion(idx)
            }
        }
        return out
    }

    static func finding(_ c: Chain) -> (Severity, String, [String], Int, String) {
        let f = DateFormatter(); f.dateStyle = .short; f.timeStyle = .medium
        let details = ["fasi: " + c.stages.map(\.rawValue).joined(separator: " → ")]
            + c.events.map { "\(f.string(from: $0.date)) · \($0.kind.label): \($0.detail) — \(tildePath($0.path))" }
            + ["presi uno per uno questi eventi possono sembrare innocui; insieme seguono lo schema di un'infezione"]
        let score = min(100, 60 + 15 * c.stages.count)
        let entry = c.events.first!
        return (Severity.fromScore(score) ?? .high, "Sequenza tipica di un'infezione partita da \((entry.path as NSString).lastPathComponent)",
                details, score, entry.path)
    }

    /// Scansione: riporta le catene degli ultimi 7 giorni.
    static func run(_ ctx: ScanContext) {
        let events = load(since: Date().addingTimeInterval(-7 * 86400))
        ctx.report.bump("eventi_cronologia", events.count)
        for c in chains(in: events) {
            let (sev, title, details, score, path) = finding(c)
            ctx.report.add(sev, "catena", title, path: path, details: details, score: score)
        }
    }
}
