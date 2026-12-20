import SwiftUI
import Charts
import WebKit
import UniformTypeIdentifiers

// MARK: - Dati dello storico

struct HistoryEntry: Identifiable {
    let id: URL
    let date: Date
    let counts: [Sev: Int]
    let findings: [Finding]
    var keys: Set<String> { Set(findings.filter { $0.severity >= .low }.map(\.key)) }
}

extension Finding {
    /// Stessa chiave della baseline del comando: riconosce lo stesso elemento tra due scansioni.
    var key: String { "\(category)|\(title)|\(path)" }
}

struct TimelineEvent: Codable, Identifiable {
    var id: String { "\(date.timeIntervalSince1970)|\(path)|\(detail)" }
    let date: Date
    let kind: String
    let path: String
    let detail: String
    let score: Int

    var label: String {
        ["download": "Download", "shellCommand": "Comando nel Terminale", "execution": "Nuovo programma o script",
         "quarantineRemoved": "Quarantena rimossa", "persistence": "Avvio automatico", "network": "Connessione di rete",
         "beacon": "Contatti ripetuti", "integrity": "File modificato", "privacy": "Permesso privacy"][kind] ?? kind
    }
    var symbol: String {
        ["download": "arrow.down.circle", "shellCommand": "terminal", "execution": "gearshape.2", "quarantineRemoved": "lock.open",
         "persistence": "arrow.clockwise.circle", "network": "network", "beacon": "dot.radiowaves.left.and.right",
         "integrity": "doc.badge.ellipsis", "privacy": "hand.raised"][kind] ?? "circle"
    }
}

extension Store {
    var cacheDir: URL { home.appendingPathComponent("Library/Caches/supertimor") }

    func loadHistory() -> [HistoryEntry] {
        let dir = cacheDir.appendingPathComponent("history")
        let files = ((try? FileManager.default.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil)) ?? [])
            .filter { $0.pathExtension == "json" }
        let iso = ISO8601DateFormatter()
        return files.compactMap { u -> HistoryEntry? in
            guard let r = (try? Data(contentsOf: u)).flatMap({ try? JSONDecoder().decode(ReportFile.self, from: $0) }),
                  let d = iso.date(from: r.generato) else { return nil }
            let counts = Dictionary(grouping: r.risultati, by: \.severity).mapValues(\.count)
            return HistoryEntry(id: u, date: d, counts: counts, findings: r.risultati)
        }.sorted { $0.date < $1.date }
    }

    func loadTimeline(days: Int = 14) -> [TimelineEvent] {
        guard let text = try? String(contentsOf: cacheDir.appendingPathComponent("timeline.jsonl"), encoding: .utf8) else { return [] }
        let dec = JSONDecoder(); dec.dateDecodingStrategy = .iso8601
        let since = Date().addingTimeInterval(-Double(days) * 86400)
        return text.split(separator: "\n").compactMap { try? dec.decode(TimelineEvent.self, from: Data($0.utf8)) }
            .filter { $0.date >= since }.sorted { $0.date > $1.date }
    }

    /// Esporta un report (l'ultimo o uno dello storico) in HTML o PDF.
    func export(pdf: Bool, from source: URL? = nil) {
        guard let cli else { alert = "Comando supertimor non trovato."; return }
        let panel = NSSavePanel()
        let f = DateFormatter(); f.dateFormat = "yyyy-MM-dd"
        panel.nameFieldStringValue = "Report SuperTimor \(f.string(from: generated ?? Date())).\(pdf ? "pdf" : "html")"
        panel.allowedContentTypes = [pdf ? .pdf : .html]
        NSApp.activate(ignoringOtherApps: true)
        guard panel.runModal() == .OK, let dest = panel.url else { return }
        let html = pdf ? FileManager.default.temporaryDirectory.appendingPathComponent("supertimor-report-\(UUID().uuidString).html") : dest
        var args = [cli, "report", "--html", html.path]
        if let source { args += ["--from", source.path] }
        let out = Store.runSync(args)
        guard out.code == 0 else { alert = "Esportazione non riuscita:\n\(out.text)"; return }
        if pdf {
            PDFMaker.shared.make(from: html, to: dest) { [weak self] err in
                try? FileManager.default.removeItem(at: html)
                if let err { self?.alert = "PDF non creato: \(err)" } else { NSWorkspace.shared.activateFileViewerSelecting([dest]) }
            }
        } else {
            NSWorkspace.shared.activateFileViewerSelecting([dest])
        }
    }
}

/// Crea il PDF dall'HTML con WebKit, impaginato in A4.
@MainActor
final class PDFMaker: NSObject, WKNavigationDelegate {
    static let shared = PDFMaker()
    private var web: WKWebView?
    private var done: ((String?) -> Void)?
    private var dest: URL?

    func make(from html: URL, to dest: URL, completion: @escaping (String?) -> Void) {
        let w = WKWebView(frame: NSRect(x: 0, y: 0, width: 794, height: 1123))   // A4 a 96 dpi
        w.navigationDelegate = self
        web = w; done = completion; self.dest = dest
        w.loadFileURL(html, allowingReadAccessTo: html.deletingLastPathComponent())
    }

    nonisolated func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
        Task { @MainActor in
            let info = NSPrintInfo()
            info.paperSize = NSSize(width: 595, height: 842)
            info.topMargin = 36; info.bottomMargin = 36; info.leftMargin = 28; info.rightMargin = 28
            info.horizontalPagination = .fit; info.verticalPagination = .automatic
            info.jobDisposition = .save
            info.dictionary()[NSPrintInfo.AttributeKey.jobSavingURL] = self.dest
            let op = webView.printOperation(with: info)
            op.showsPrintPanel = false; op.showsProgressPanel = false
            op.view?.frame = webView.bounds
            // Serve una finestra (anche invisibile) perché WebKit impagini.
            let win = NSWindow(contentRect: webView.frame, styleMask: [.borderless], backing: .buffered, defer: false)
            win.contentView = webView
            op.runModal(for: win, delegate: nil, didRun: nil, contextInfo: nil)
            DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) {
                let ok = self.dest.map { FileManager.default.fileExists(atPath: $0.path) } ?? false
                self.done?(ok ? nil : "WebKit non ha prodotto il file")
                self.web = nil; self.done = nil
                win.contentView = nil
            }
        }
    }

    nonisolated func webView(_ webView: WKWebView, didFail navigation: WKNavigation!, withError error: Error) {
        Task { @MainActor in self.done?(error.localizedDescription); self.web = nil }
    }
}

// MARK: - Scheda Storico

struct HistoryView: View {
    @EnvironmentObject var store: Store
    @State private var entries: [HistoryEntry] = []
    @State private var events: [TimelineEvent] = []

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                if entries.isEmpty {
                    ContentUnavailableView("Ancora nessuno storico", systemImage: "chart.xyaxis.line",
                                           description: Text("Ogni scansione viene conservata qui: fai una scansione per iniziare."))
                } else {
                    chart
                    changes
                }
                timeline
            }
            .padding(20)
        }
        .onAppear(perform: load)
        .onChange(of: store.generated) { _, _ in load() }
    }

    func load() { entries = store.loadHistory(); events = store.loadTimeline() }

    struct Point: Identifiable { let id = UUID(); let date: Date; let sev: String; let n: Int }
    var points: [Point] {
        entries.flatMap { e in [(Sev.high, "Alto"), (.medium, "Medio"), (.low, "Basso")].map { Point(date: e.date, sev: $0.1, n: e.counts[$0.0] ?? 0) } }
    }

    var chart: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Rischio nel tempo").font(.headline)
            Chart(points) { p in
                LineMark(x: .value("Data", p.date), y: .value("Risultati", p.n))
                    .foregroundStyle(by: .value("Livello", p.sev))
                    .interpolationMethod(.monotone)
                PointMark(x: .value("Data", p.date), y: .value("Risultati", p.n))
                    .foregroundStyle(by: .value("Livello", p.sev))
            }
            .chartForegroundStyleScale(["Alto": Color.red, "Medio": Color.orange, "Basso": Color.blue])
            .frame(height: 180)
            Text("\(entries.count) scansioni conservate, dal \(entries.first!.date.formatted(date: .abbreviated, time: .omitted))")
                .font(.caption).foregroundStyle(.secondary)
        }
    }

    @ViewBuilder var changes: some View {
        if entries.count >= 2 {
            let last = entries[entries.count - 1], prev = entries[entries.count - 2]
            let added = last.findings.filter { $0.severity >= .low && !prev.keys.contains($0.key) }
            let removed = prev.findings.filter { $0.severity >= .low && !last.keys.contains($0.key) }
            VStack(alignment: .leading, spacing: 8) {
                Text("Cosa è cambiato").font(.headline)
                Text("Dalla scansione del \(prev.date.formatted(date: .abbreviated, time: .shortened)) a quella del \(last.date.formatted(date: .abbreviated, time: .shortened))")
                    .font(.caption).foregroundStyle(.secondary)
                if added.isEmpty && removed.isEmpty { Text("Nessuna differenza.").foregroundStyle(.secondary) }
                ForEach(added.sorted { $0.severity > $1.severity }) { f in
                    Label { Text(f.title) + Text("  nuovo").foregroundColor(.secondary) } icon: { Image(systemName: "plus.circle.fill").foregroundStyle(f.severity.color) }
                }
                ForEach(removed.sorted { $0.severity > $1.severity }) { f in
                    Label { Text(f.title).strikethrough() + Text("  risolto").foregroundColor(.secondary) } icon: { Image(systemName: "checkmark.circle.fill").foregroundStyle(.green) }
                }
            }
        }
    }

    var timeline: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Cronologia degli eventi (14 giorni)").font(.headline)
            Text("Gli eventi sospetti visti dalla protezione in tempo reale. Una sequenza in più fasi (entrata, esecuzione, avvio automatico, contatto con un server) diventa una minaccia «catena».")
                .font(.caption).foregroundStyle(.secondary)
            if events.isEmpty { Text("Nessun evento.").foregroundStyle(.secondary) }
            ForEach(events.prefix(200)) { e in
                HStack(alignment: .top, spacing: 10) {
                    Image(systemName: e.symbol).foregroundStyle(e.score >= 40 ? .orange : .secondary).frame(width: 20)
                    VStack(alignment: .leading, spacing: 2) {
                        Text("\(e.label): \(e.detail)").lineLimit(2)
                        Text("\(e.date.formatted(date: .abbreviated, time: .shortened)) · \(e.path.tilde)").font(.caption).foregroundStyle(.secondary).lineLimit(1)
                    }
                }
            }
        }
    }
}
