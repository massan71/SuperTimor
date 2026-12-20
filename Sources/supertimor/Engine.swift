import Foundation

enum Engine {
    static let lastReport = Paths.cacheDir.appendingPathComponent("last-report.json")

    /// Correlazione: se lo stesso programma compare in più categorie (avvio automatico, processo,
    /// rete, file, privacy) i segnali si rafforzano a vicenda e producono un'unica minaccia con punteggio complessivo.
    static func correlate(_ report: Report) {
        report.update { findings in
            var groups: [String: [Int]] = [:]
            for (i, f) in findings.enumerated() {
                guard let t = f.target, !t.isEmpty, f.severity >= .low else { continue }
                groups[t, default: []].append(i)
            }
            for (target, idx) in groups {
                let cats = Set(idx.map { findings[$0].category })
                guard cats.count >= 2 else { continue }
                let base = idx.compactMap { findings[$0].score }.max() ?? 0
                let total = base + 20 * (cats.count - 1)
                let sev = Severity.fromScore(total) ?? .low
                let ids = idx.map { findings[$0].id }
                for i in idx { findings[i].correlated = ids }
                let pids = Array(Set(idx.flatMap { findings[$0].pids ?? [] }))
                let plist = idx.compactMap { findings[$0].plist }.first
                findings.append(Finding(
                    id: "C\(findings.count + 1)", severity: sev, category: "minaccia correlata",
                    title: "\((target as NSString).lastPathComponent): segnali in \(cats.sorted().joined(separator: ", "))",
                    path: target,
                    details: ["punteggio complessivo \(total) (base \(base) + \(cats.count - 1) categorie collegate)",
                              "elementi collegati: \(ids.joined(separator: ", "))"],
                    score: total, sha256: idx.compactMap { findings[$0].sha256 }.first,
                    excerpt: idx.compactMap { findings[$0].excerpt }.first,
                    pids: pids.isEmpty ? nil : pids, plist: plist, target: target, correlated: ids))
            }
        }
    }

    /// Baseline: confronta con la scansione precedente e segna gli elementi nuovi.
    static func applyBaseline(_ report: Report, save: Bool) -> Bool {
        let prev = (try? Data(contentsOf: Paths.baselineFile)).flatMap { try? JSONDecoder().decode([String].self, from: $0) }
        if let prev {
            let set = Set(prev)
            report.update { f in for i in f.indices where f[i].severity >= .low { f[i].isNew = !set.contains(f[i].baselineKey) } }
        }
        if save {
            Paths.ensure(Paths.configDir)
            try? JSONEncoder().encode(report.findings.map(\.baselineKey)).write(to: Paths.baselineFile)
        }
        return prev != nil
    }

    /// Ricerca online degli hash già segnalati (VirusTotal, OTX). Mai file interi: solo l'hash SHA-256.
    static func onlineLookups(_ report: Report, config: Config) {
        let vt = config.virustotal_api_key.flatMap { $0.isEmpty ? nil : $0 }
        let otx = config.otx_api_key.flatMap { $0.isEmpty ? nil : $0 }
        guard vt != nil || otx != nil else { report.note("--online: nessuna chiave VirusTotal/OTX configurata"); return }
        var done: [String: [String]] = [:]
        let targets = report.findings.filter { $0.severity >= .medium && $0.sha256 != nil }
        for (n, f) in targets.prefix(25).enumerated() {
            let h = f.sha256!
            if done[h] == nil {
                var res: [String] = []
                if let vt { if n > 0 { sleep(15) }; if let s = OnlineLookup.virusTotal(h, key: vt) { res.append(s) } } // limite gratuito: 4/min
                if let otx, let s = OnlineLookup.otx(h, key: otx) { res.append(s) }
                done[h] = res
            }
            report.update { all in
                if let i = all.firstIndex(where: { $0.id == f.id }) { all[i].details += done[h] ?? [] }
            }
        }
    }

    static func save(_ report: Report, to url: URL) {
        let enc = JSONEncoder(); enc.outputFormatting = [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        let payload: [String: AnyEncodable] = [
            "generato": AnyEncodable(isoNow()),
            "statistiche": AnyEncodable(report.stats),
            "note": AnyEncodable(report.notes),
            "risultati": AnyEncodable(report.findings),
        ]
        Paths.ensure(url.deletingLastPathComponent())
        try? enc.encode(payload).write(to: url, options: .atomic)
    }

    static func loadReport(_ url: URL) -> Report? {
        struct Wrapper: Decodable { let risultati: [Finding]; let note: [String]?; let statistiche: [String: Int]? }
        guard let w = (try? Data(contentsOf: url)).flatMap({ try? JSONDecoder().decode(Wrapper.self, from: $0) }) else { return nil }
        let r = Report()
        r.restore(findings: w.risultati, notes: (w.note ?? []).filter { !$0.hasPrefix("Giudizio AI") }, stats: w.statistiche ?? [:])
        return r
    }

    static func loadFindings(_ url: URL) -> [Finding]? {
        struct Wrapper: Decodable { let risultati: [Finding] }
        return (try? Data(contentsOf: url)).flatMap { try? JSONDecoder().decode(Wrapper.self, from: $0).risultati }
    }

    static func print(_ report: Report, min: Severity, color: Bool, elapsed: TimeInterval, hadBaseline: Bool) {
        func c(_ s: Severity, _ t: String) -> String { color ? "\(s.color)\(t)\u{1B}[0m" : t }
        let filtered = report.findings.filter { $0.severity >= min }
        let catRank = Dictionary(grouping: filtered, by: \.category).mapValues { fs in
            (fs.map(\.severity).max() ?? .info, fs.compactMap(\.score).max() ?? 0)
        }
        let shown = filtered.sorted { a, b in
            let ra = catRank[a.category]!, rb = catRank[b.category]!
            if ra.0 != rb.0 { return ra.0 > rb.0 }
            if a.category != b.category { return ra.1 != rb.1 ? ra.1 > rb.1 : a.category < b.category }
            if a.severity != b.severity { return a.severity > b.severity }
            return (a.score ?? 0) > (b.score ?? 0)
        }
        var cat = ""
        for f in shown {
            if f.category != cat { cat = f.category; Swift.print("\n== \(cat.uppercased()) ==") }
            let tag = c(f.severity, "[\(f.severity.label)]")
            let new = (hadBaseline && f.isNew == true) ? c(.medium, " NUOVO") : ""
            let sc = f.score.map { " (punteggio \($0))" } ?? ""
            Swift.print("  \(tag)\(new) \(f.id) \(f.title)\(sc)")
            if !f.path.isEmpty { Swift.print("        \(tildePath(f.path))") }
            for d in f.details { Swift.print("        - \(d)") }
            if let ai = f.ai {
                Swift.print("        ✦ AI: \(ai.verdict.uppercased()) — rischio \(ai.risk)/100")
                Swift.print("          \(ai.explanation)")
                for a in ai.actions { Swift.print("          → \(a)") }
            }
        }
        let counts = Dictionary(grouping: report.findings, by: \.severity).mapValues(\.count)
        Swift.print("\n== RIEPILOGO ==")
        Swift.print("  " + [Severity.high, .medium, .low, .info].map { c($0, "\($0.label): \(counts[$0] ?? 0)") }.joined(separator: "  "))
        Swift.print("  " + report.stats.sorted { $0.key < $1.key }.map { "\($0.key)=\($0.value)" }.joined(separator: ", ")
                    + String(format: "  (%.1fs)", elapsed))
        if !hadBaseline { Swift.print("  baseline creata: dalla prossima scansione vedrai cosa è cambiato") }
        for n in report.notes { Swift.print("  nota: \(n)") }
        switch report.worst {
        case .high: Swift.print(c(.high, "\n  Trovati elementi ad ALTO rischio. Verificali, poi usa `supertimor remove` per metterli in quarantena."))
        case .medium: Swift.print(c(.medium, "\n  Nessun rischio alto; controlla gli elementi MEDI."))
        default: Swift.print("\n  Nessun elemento sospetto rilevante.")
        }
    }
}

struct AnyEncodable: Encodable {
    private let enc: (Encoder) throws -> Void
    init<T: Encodable>(_ v: T) { enc = v.encode }
    func encode(to e: Encoder) throws { try enc(e) }
}
