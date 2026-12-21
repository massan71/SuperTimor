import Foundation
import AppKit

// MARK: - Modelli letti dai file JSON di supertimor

enum Sev: Int, Codable, Comparable, CaseIterable, Identifiable {
    case info = 0, low, medium, high
    var id: Int { rawValue }
    static func < (a: Sev, b: Sev) -> Bool { a.rawValue < b.rawValue }
    var label: String { ["Info", "Basso", "Medio", "Alto"][rawValue] }
    var symbol: String { ["info.circle", "exclamationmark.circle", "exclamationmark.triangle.fill", "xmark.octagon.fill"][rawValue] }
}

struct AIVerdict: Codable, Hashable { let verdict: String; let risk: Int; let explanation: String; let actions: [String] }

struct Finding: Codable, Identifiable, Hashable {
    let id: String
    let severity: Sev
    let category: String
    let title: String
    let path: String
    let details: [String]
    let score: Int?
    let sha256: String?
    let excerpt: String?
    let ai: AIVerdict?
    let isNew: Bool?
    let pids: [Int]?
    let plist: String?
    let target: String?

    static let manualCategories: Set<String> = ["certificati", "profili", "privacy", "vulnerabilità", "sistema", "terminale", "catena"]
    var removable: Bool { !Finding.manualCategories.contains(category) && (plist != nil || target != nil || pids?.isEmpty == false) }
}

struct ReportFile: Codable {
    let generato: String
    let statistiche: [String: Int]?
    let note: [String]?
    let risultati: [Finding]
}

struct QEntry: Codable, Identifiable, Hashable {
    let id: String
    let original: String
    let stored: String
    let date: String
    let reason: String
}

// MARK: - Stato dell'app

@MainActor
final class Store: ObservableObject {
    @Published var findings: [Finding] = []
    @Published var notes: [String] = []
    @Published var stats: [String: Int] = [:]
    @Published var generated: Date?
    @Published var quarantine: [QEntry] = []
    @Published var watchRunning = false
    @Published var running: String?          // nome dell'operazione in corso
    @Published var progress = ""
    @Published var lastOutput = ""
    @Published var alert: String?

    let home = FileManager.default.homeDirectoryForCurrentUser
    var reportURL: URL { home.appendingPathComponent("Library/Caches/supertimor/last-report.json") }
    var manifestURL: URL { home.appendingPathComponent("Library/Application Support/supertimor/Quarantine/manifest.json") }

    /// Il comando supertimor: prima quello incluso nell'app, poi quelli installati.
    var cli: String? { Store.findCLI() }

    nonisolated static func quarantineEntry(_ id: String) -> QEntry? {
        let u = FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Application Support/supertimor/Quarantine/manifest.json")
        return (try? Data(contentsOf: u)).flatMap { try? JSONDecoder().decode([QEntry].self, from: $0) }?.first { $0.id == id }
    }

    nonisolated static func findCLI() -> String? {
        let home = FileManager.default.homeDirectoryForCurrentUser
        var candidates: [String] = []
        if let bundled = Bundle.main.resourceURL?.appendingPathComponent("supertimor").path { candidates.append(bundled) }
        candidates += [home.appendingPathComponent(".local/bin/supertimor").path, "/usr/local/bin/supertimor", "/opt/homebrew/bin/supertimor"]
        return candidates.first { FileManager.default.isExecutableFile(atPath: $0) }
    }

    var worst: Sev { findings.map(\.severity).max() ?? .info }
    var relevant: [Finding] { findings.filter { $0.severity >= .low }.sorted { ($0.severity, $0.score ?? 0) > ($1.severity, $1.score ?? 0) } }
    func count(_ s: Sev) -> Int { findings.filter { $0.severity == s }.count }

    init() {
        reload()
        restoreWatchIfNeeded()
    }

    /// Dopo un `brew upgrade` la cask ferma il monitoraggio e brew riapre l'app: se il monitoraggio
    /// era attivo (file watch-enabled.json scritto da `supertimor watch --install`) lo riattiva.
    func restoreWatchIfNeeded() {
        guard let cli else { return }
        let marker = home.appendingPathComponent(".config/supertimor/watch-enabled.json")
        let uid = getuid()
        Task.detached { [weak self] in
            // Qualunque comando sposta prima i dati del vecchio MacScan nelle cartelle di SuperTimor.
            _ = Store.runSync([cli, "version"])
            if FileManager.default.fileExists(atPath: marker.path),
               Store.runSync(["/bin/launchctl", "print", "gui/\(uid)/com.supertimor.watch"]).code != 0 {
                _ = Store.runSync([cli, "watch", "--restore"])
            }
            await MainActor.run { self?.reload() }
        }
    }


    func reload() {
        if let d = try? Data(contentsOf: reportURL), let r = try? JSONDecoder().decode(ReportFile.self, from: d) {
            findings = r.risultati
            notes = r.note ?? []
            stats = r.statistiche ?? [:]
            generated = ISO8601DateFormatter().date(from: r.generato)
        }
        quarantine = (try? Data(contentsOf: manifestURL)).flatMap { try? JSONDecoder().decode([QEntry].self, from: $0) } ?? []
        let uid = getuid()
        Task.detached { [weak self] in
            let out = Store.runSync(["/bin/launchctl", "print", "gui/\(uid)/com.supertimor.watch"])
            let on = out.code == 0 && out.text.contains("state = running")
            await MainActor.run { self?.watchRunning = on }
        }
    }

    // MARK: Azioni

    func scan(quick: Bool) { run(quick ? "Scansione rapida" : "Scansione completa", quick ? ["scan", "--quick", "--no-color"] : ["scan", "--no-color"]) }
    func update() { run("Aggiornamento fonti", ["update"]) }
    func analyze(provider: String, model: String) {
        var a = ["analyze", "--yes", "--ai-provider", provider]
        if !model.trimmingCharacters(in: .whitespaces).isEmpty { a += ["--ai-model", model] }
        run("Analisi AI", a, showOutput: true)
    }
    func remove(_ ids: [String]) { run("Quarantena", ["remove"] + ids + ["--yes"], showOutput: true) }
    func restore(_ ids: [String]) { run("Ripristino", ["restore"] + ids, showOutput: true) }
    func setWatch(_ on: Bool) { run(on ? "Attivazione monitoraggio" : "Disattivazione monitoraggio", ["watch", on ? "--install" : "--uninstall"]) }
    func openConfig() {
        run("Configurazione", ["config"]) { [weak self] in
            guard let self else { return }
            NSWorkspace.shared.open(self.home.appendingPathComponent(".config/supertimor/config.json"))
        }
    }

    func reveal(_ path: String) {
        if FileManager.default.fileExists(atPath: path) { NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: path)]) }
        else { alert = "Il file non esiste più:\n\(path)" }
    }

    /// Esegue supertimor in background; le righe «→ …» su stderr diventano l'avanzamento.
    func run(_ name: String, _ args: [String], showOutput: Bool = false, then: (() -> Void)? = nil) {
        guard running == nil else { return }
        guard let cli else { alert = "Comando supertimor non trovato. Reinstalla l'app."; return }
        running = name; progress = ""
        Task.detached { [weak self] in
            let p = Process()
            p.executableURL = URL(fileURLWithPath: cli)
            p.arguments = args
            p.standardInput = FileHandle.nullDevice
            let out = Pipe(), err = Pipe()
            p.standardOutput = out; p.standardError = err
            err.fileHandleForReading.readabilityHandler = { h in
                let s = String(decoding: h.availableData, as: UTF8.self)
                guard let line = s.split(separator: "\n").last(where: { $0.hasPrefix("→") }) else { return }
                let text = line.dropFirst(2).trimmingCharacters(in: .whitespaces)
                Task { @MainActor in self?.progress = text }
            }
            var text = ""
            do {
                try p.run()
                let data = out.fileHandleForReading.readDataToEndOfFile()
                p.waitUntilExit()
                text = String(decoding: data, as: UTF8.self)
            } catch { text = "Impossibile avviare supertimor: \(error.localizedDescription)" }
            err.fileHandleForReading.readabilityHandler = nil
            let output = text
            await MainActor.run {
                guard let self else { return }
                self.running = nil; self.progress = ""
                self.lastOutput = output
                self.reload()
                if showOutput, !output.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                    self.alert = String(output.suffix(2500))
                }
                then?()
            }
        }
    }

    nonisolated static func runSync(_ args: [String]) -> (code: Int32, text: String) {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: args[0])
        p.arguments = Array(args.dropFirst())
        let pipe = Pipe(); p.standardOutput = pipe; p.standardError = pipe
        guard (try? p.run()) != nil else { return (127, "") }
        let d = pipe.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        return (p.terminationStatus, String(decoding: d, as: UTF8.self))
    }
}

extension String {
    var tilde: String {
        let h = FileManager.default.homeDirectoryForCurrentUser.path
        return hasPrefix(h) ? "~" + dropFirst(h.count) : self
    }
}
