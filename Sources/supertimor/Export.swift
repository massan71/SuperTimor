import Foundation

/// Storico delle scansioni ed esportazione del report in HTML.
enum History {
    static var dir: URL { Paths.cacheDir.appendingPathComponent("history") }

    /// Conserva una copia di ogni scansione completa (le ultime 60).
    static func archive(_ report: Report) {
        let f = DateFormatter(); f.dateFormat = "yyyyMMdd-HHmmss"
        Engine.save(report, to: dir.appendingPathComponent("report-\(f.string(from: Date())).json"))
        let files = ((try? FileManager.default.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil)) ?? [])
            .filter { $0.lastPathComponent.hasPrefix("report-") }.sorted { $0.lastPathComponent < $1.lastPathComponent }
        for old in files.dropLast(60) { try? FileManager.default.removeItem(at: old) }
    }
}

enum HTMLExport {
    static func esc(_ s: String) -> String {
        s.replacingOccurrences(of: "&", with: "&amp;").replacingOccurrences(of: "<", with: "&lt;")
            .replacingOccurrences(of: ">", with: "&gt;").replacingOccurrences(of: "\"", with: "&quot;")
    }

    static func render(_ report: Report, generated: String, min: Severity = .low) -> String {
        let fs = report.findings.filter { $0.severity >= min }
            .sorted { ($0.severity, $0.score ?? 0) > ($1.severity, $1.score ?? 0) }
        let counts = Dictionary(grouping: report.findings, by: \.severity).mapValues(\.count)
        let host = Host.current().localizedName ?? "Mac"
        let colors: [Severity: String] = [.high: "#d70015", .medium: "#c25e00", .low: "#0066cc", .info: "#6e6e73"]
        var h = """
        <!DOCTYPE html><html lang="it"><head><meta charset="utf-8"><title>Report SuperTimor</title>
        <style>
        body{font:14px -apple-system,BlinkMacSystemFont,"Helvetica Neue",sans-serif;color:#1d1d1f;max-width:960px;margin:32px auto;padding:0 24px}
        h1{font-size:26px;margin:0 0 4px} .sub{color:#6e6e73;margin-bottom:24px}
        .cards{display:flex;gap:12px;margin:16px 0 28px} .card{flex:1;border:1px solid #e5e5ea;border-radius:12px;padding:12px 16px}
        .card b{font-size:26px;display:block} h2{font-size:17px;margin:28px 0 8px;border-bottom:1px solid #e5e5ea;padding-bottom:6px}
        .f{border:1px solid #e5e5ea;border-left-width:5px;border-radius:10px;padding:10px 14px;margin:10px 0;break-inside:avoid}
        .t{font-weight:600} .p{font:12px ui-monospace,Menlo,monospace;color:#3a3a3c;word-break:break-all;margin:4px 0}
        .b{display:inline-block;font-size:11px;font-weight:700;color:#fff;border-radius:6px;padding:1px 7px;margin-right:6px}
        ul{margin:6px 0 0 18px;padding:0} li{margin:2px 0} .ai{background:#f2f2f7;border-radius:8px;padding:6px 10px;margin-top:6px}
        pre{background:#f5f5f7;border-radius:8px;padding:8px;white-space:pre-wrap;font-size:12px;max-height:240px;overflow:hidden}
        .muted{color:#6e6e73} table{border-collapse:collapse} td{padding:2px 12px 2px 0}
        </style></head><body>
        <h1>Report SuperTimor</h1>
        <div class="sub">\(esc(host)) · \(esc(generated)) · solo i risultati da \(min.label) in su</div>
        <div class="cards">
        """
        for s in [Severity.high, .medium, .low] {
            h += "<div class=\"card\" style=\"border-top:4px solid \(colors[s]!)\"><b>\(counts[s] ?? 0)</b>rischio \(s.label.lowercased())</div>"
        }
        h += "</div>"
        if fs.isEmpty { h += "<p>Nessun problema trovato.</p>" }
        let cats = Dictionary(grouping: fs, by: \.category)
        let order = cats.keys.sorted { (cats[$0]!.map(\.severity).max()!, $1) > (cats[$1]!.map(\.severity).max()!, $0) }
        for cat in order {
            h += "<h2>\(esc(cat.capitalized))</h2>"
            for f in cats[cat]! {
                let c = colors[f.severity]!
                h += "<div class=\"f\" style=\"border-left-color:\(c)\"><div class=\"t\"><span class=\"b\" style=\"background:\(c)\">\(f.severity.label)</span>\(esc(f.title))"
                if let s = f.score { h += " <span class=\"muted\">· punteggio \(s)</span>" }
                if f.isNew == true { h += " <span class=\"muted\">· nuovo</span>" }
                h += "</div>"
                if !f.path.isEmpty { h += "<div class=\"p\">\(esc(tildePath(f.path)))</div>" }
                if !f.details.isEmpty { h += "<ul>" + f.details.map { "<li>\(esc($0))</li>" }.joined() + "</ul>" }
                if let a = f.ai { h += "<div class=\"ai\">✦ AI: <b>\(esc(a.verdict))</b> (\(a.risk)/100) — \(esc(a.explanation))</div>" }
                if let sha = f.sha256 { h += "<div class=\"p muted\">sha256 \(sha)</div>" }
                h += "</div>"
            }
        }
        if !report.notes.isEmpty { h += "<h2>Note</h2><ul>" + report.notes.map { "<li>\(esc($0))</li>" }.joined() + "</ul>" }
        if !report.stats.isEmpty {
            h += "<h2>Statistiche</h2><table>" + report.stats.sorted { $0.key < $1.key }
                .map { "<tr><td>\(esc($0.key.replacingOccurrences(of: "_", with: " ")))</td><td>\($0.value)</td></tr>" }.joined() + "</table>"
        }
        h += "<p class=\"muted\" style=\"margin-top:32px\">Generato da SuperTimor · github.com/massan71/SuperTimor</p></body></html>"
        return h
    }
}
