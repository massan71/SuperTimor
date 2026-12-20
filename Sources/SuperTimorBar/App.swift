import SwiftUI
import AppKit
import UserNotifications

@main
struct SuperTimorBarApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var delegate
    @StateObject private var store = Store()
    @StateObject private var config = ConfigFile()

    var body: some Scene {
        MenuBarExtra {
            MenuView().environmentObject(store)
        } label: {
            MenuBarLabel(store: store, delegate: delegate)
        }
        .menuBarExtraStyle(.window)

        Window("SuperTimor — Risultati", id: "results") {
            ResultsView().environmentObject(store).environmentObject(config).frame(minWidth: 860, minHeight: 520)
        }
        // Finestra normale invece della scena Settings: in un'app solo-barra-dei-menu
        // SettingsLink spesso non porta la finestra in primo piano.
        Window("SuperTimor — Impostazioni", id: "settings") {
            SettingsView().environmentObject(store).environmentObject(config)
        }
        .windowResizability(.contentSize)
    }
}

// MARK: - Colori

extension Sev {
    var color: Color {
        switch self { case .info: return .secondary; case .low: return .blue; case .medium: return .orange; case .high: return .red }
    }
}

struct SevBadge: View {
    let sev: Sev
    var body: some View {
        Label(sev.label, systemImage: sev.symbol)
            .font(.caption.weight(.semibold))
            .padding(.horizontal, 6).padding(.vertical, 2)
            .background(sev.color.opacity(0.15), in: Capsule())
            .foregroundStyle(sev.color)
    }
}

// MARK: - Menu nella barra

struct MenuView: View {
    @EnvironmentObject var store: Store
    @State private var delivered = 0
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Image(nsImage: NSApp.applicationIconImage).resizable().frame(width: 32, height: 32)
                VStack(alignment: .leading) {
                    Text("SuperTimor").font(.headline)
                    Text(statusLine).font(.caption).foregroundStyle(.secondary)
                }
                Spacer()
            }

            HStack(spacing: 8) {
                ForEach([Sev.high, .medium, .low], id: \.self) { s in
                    VStack {
                        Text("\(store.count(s))").font(.title3.monospacedDigit().weight(.semibold)).foregroundStyle(s.color)
                        Text(s.label).font(.caption2).foregroundStyle(.secondary)
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 6)
                    .background(.quaternary.opacity(0.5), in: RoundedRectangle(cornerRadius: 8))
                }
            }

            if let r = store.running {
                VStack(alignment: .leading, spacing: 4) {
                    ProgressView().controlSize(.small)
                    Text(r).font(.callout.weight(.medium))
                    if !store.progress.isEmpty { Text(store.progress).font(.caption).foregroundStyle(.secondary).lineLimit(1) }
                }
            } else {
                HStack {
                    Button { store.scan(quick: true) } label: { Label("Rapida", systemImage: "bolt") }
                    Button { store.scan(quick: false) } label: { Label("Completa", systemImage: "magnifyingglass") }
                    Button { store.update() } label: { Label("Aggiorna", systemImage: "arrow.down.circle") }
                }
                .buttonStyle(.bordered).controlSize(.small)
            }

            Toggle(isOn: Binding(get: { store.watchRunning }, set: { store.setWatch($0) })) {
                VStack(alignment: .leading) {
                    Text("Protezione in tempo reale")
                    Text(store.watchRunning ? "Attiva" : "Disattivata").font(.caption).foregroundStyle(.secondary)
                }
            }
            .toggleStyle(.switch).disabled(store.running != nil)

            let top = store.relevant.filter { $0.severity >= .medium }.prefix(5)
            if !top.isEmpty {
                Divider()
                Text("Da controllare").font(.caption.weight(.semibold)).foregroundStyle(.secondary)
                ForEach(Array(top)) { f in
                    Button { open("results") } label: {
                        HStack {
                            Image(systemName: f.severity.symbol).foregroundStyle(f.severity.color)
                            Text(f.title).lineLimit(1).truncationMode(.middle)
                            Spacer()
                        }
                    }
                    .buttonStyle(.plain)
                }
            }

            if delivered > 0 {
                Button {
                    UNUserNotificationCenter.current().removeAllDeliveredNotifications()
                    delivered = 0
                } label: {
                    Label("Cancella notifiche (\(delivered))", systemImage: "bell.slash")
                }
                .buttonStyle(.borderless)
                .help("Toglie tutte le notifiche di SuperTimor dal Centro Notifiche. I risultati restano nell'app.")
            }

            Divider()
            HStack {
                Button("Apri risultati") { open("results") }
                Spacer()
                Button("Impostazioni") { open("settings") }
                Button("Esci") { NSApp.terminate(nil) }
            }
            .buttonStyle(.borderless)
        }
        .padding(14)
        .frame(width: 340)
        .onAppear {
            store.reload()
            UNUserNotificationCenter.current().getDeliveredNotifications { list in
                let n = list.count
                Task { @MainActor in delivered = n }
            }
        }
        .alert("SuperTimor", isPresented: Binding(get: { store.alert != nil }, set: { if !$0 { store.alert = nil } })) {
            Button("OK") { store.alert = nil }
        } message: { Text(store.alert ?? "") }
    }

    var statusLine: String {
        guard let d = store.generated else { return "Nessuna scansione eseguita" }
        let f = RelativeDateTimeFormatter(); f.locale = Locale(identifier: "it_IT")
        return "Ultima scansione \(f.localizedString(for: d, relativeTo: Date()))"
    }

    func open(_ id: String) {
        // Prima attiva l'app (che non ha icona nel Dock), poi apre la finestra e la porta davanti.
        NSApp.activate(ignoringOtherApps: true)
        openWindow(id: id)
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.1) {
            NSApp.windows.first { $0.identifier?.rawValue.contains(id) == true || $0.title.contains(id == "settings" ? "Impostazioni" : "Risultati") }?
                .makeKeyAndOrderFront(nil)
            NSApp.activate(ignoringOtherApps: true)
        }
    }
}

// MARK: - Finestra dei risultati

struct ResultsView: View {
    @EnvironmentObject var store: Store
    @State private var tab = 0
    @State private var selection: Finding.ID?
    @State private var minSev: Sev = .low
    @State private var search = ""
    @State private var confirmRemove: Finding?
    @State private var confirmAI = false
    @EnvironmentObject var config: ConfigFile
    private var aiProvider: String { config.aiProvider }

    var filtered: [Finding] {
        store.findings.filter { $0.severity >= minSev }
            .filter { search.isEmpty || $0.title.localizedCaseInsensitiveContains(search) || $0.path.localizedCaseInsensitiveContains(search) }
            .sorted { ($0.severity, $0.score ?? 0) > ($1.severity, $1.score ?? 0) }
    }

    var body: some View {
        VStack(spacing: 0) {
            Picker("", selection: $tab) {
                Text("Risultati (\(store.relevant.count))").tag(0)
                Text("Quarantena (\(store.quarantine.count))").tag(1)
                Text("Storico").tag(3)
                Text("Note").tag(2)
            }
            .pickerStyle(.segmented).labelsHidden().padding(10).frame(maxWidth: 560)

            switch tab {
            case 0: results
            case 1: QuarantineView()
            case 3: HistoryView()
            default: notesView
            }
        }
        .toolbar {
            ToolbarItemGroup {
                if let r = store.running {
                    ProgressView().controlSize(.small)
                    Text(store.progress.isEmpty ? r : store.progress).font(.caption).foregroundStyle(.secondary).lineLimit(1).frame(maxWidth: 260)
                }
                Button { store.scan(quick: false) } label: { Label("Scansione completa", systemImage: "magnifyingglass") }
                    .disabled(store.running != nil)
                Button { confirmAI = true } label: { Label("Analizza con AI", systemImage: "sparkles") }
                    .disabled(store.running != nil || store.findings.isEmpty)
                Button {
                    UNUserNotificationCenter.current().removeAllDeliveredNotifications()
                } label: { Label("Cancella notifiche", systemImage: "bell.slash") }
                    .help("Toglie tutte le notifiche di SuperTimor dal Centro Notifiche. I risultati restano qui.")
                Menu {
                    Button("Esporta report in HTML…") { store.export(pdf: false) }
                    Button("Esporta report in PDF…") { store.export(pdf: true) }
                } label: { Label("Esporta", systemImage: "square.and.arrow.up") }
                    .disabled(store.findings.isEmpty && store.generated == nil)
            }
        }
        .confirmationDialog("Analizzare i risultati con l'AI?", isPresented: $confirmAI) {
            Button("Analizza con \(aiProvider == "ollama" ? "Ollama (locale)" : "Claude")") { store.analyze(provider: config.aiProvider, model: config.aiModel) }
        } message: {
            Text(aiProvider == "ollama"
                 ? "L'analisi avviene sul tuo Mac con Ollama: i dati non escono dal computer."
                 : "Verranno inviati a Claude solo metadati ed estratti delle voci segnalate (rischio medio o alto), con nome utente, email e segreti oscurati. Nessun file intero.")
        }
        .alert("SuperTimor", isPresented: Binding(get: { store.alert != nil }, set: { if !$0 { store.alert = nil } })) {
            Button("OK") { store.alert = nil }
        } message: { Text(store.alert ?? "") }
        .onAppear { store.reload() }
    }

    var results: some View {
        NavigationSplitView {
            List(filtered, selection: $selection) { f in
                HStack(alignment: .top) {
                    Image(systemName: f.severity.symbol).foregroundStyle(f.severity.color)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(f.title).lineLimit(2)
                        Text(f.category.capitalized + (f.isNew == true ? " · nuovo" : "")).font(.caption).foregroundStyle(.secondary)
                    }
                }
                .tag(f.id)
            }
            .searchable(text: $search, placement: .sidebar, prompt: "Cerca")
            .safeAreaInset(edge: .bottom) {
                Picker("Mostra da", selection: $minSev) {
                    ForEach(Sev.allCases) { Text($0.label).tag($0) }
                }
                .padding(8)
            }
            .navigationSplitViewColumnWidth(min: 280, ideal: 340)
        } detail: {
            if let id = selection, let f = store.findings.first(where: { $0.id == id }) {
                FindingDetail(finding: f, onRemove: { confirmRemove = f })
            } else {
                ContentUnavailableView("Seleziona un risultato", systemImage: "shield",
                                       description: Text(store.generated == nil ? "Esegui una scansione dal menu." : "\(filtered.count) risultati"))
            }
        }
        .confirmationDialog("Mettere in quarantena?", isPresented: Binding(get: { confirmRemove != nil }, set: { if !$0 { confirmRemove = nil } }),
                            presenting: confirmRemove) { f in
            Button("Ferma e metti in quarantena", role: .destructive) { store.remove([f.id]); confirmRemove = nil }
        } message: { f in
            Text("«\(f.title)»: i processi collegati verranno fermati, il servizio di avvio scaricato e i file spostati in quarantena. Potrai ripristinarli in qualsiasi momento.")
        }
    }

    var notesView: some View {
        List {
            if let d = store.generated { Text("Scansione del \(d.formatted(date: .abbreviated, time: .shortened))").font(.headline) }
            ForEach(store.notes, id: \.self) { Text($0) }
            Section("Statistiche") {
                ForEach(store.stats.sorted { $0.key < $1.key }, id: \.key) { k, v in
                    LabeledContent(k.replacingOccurrences(of: "_", with: " "), value: "\(v)")
                }
            }
        }
    }
}

struct FindingDetail: View {
    @EnvironmentObject var store: Store
    let finding: Finding
    let onRemove: () -> Void

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                HStack { SevBadge(sev: finding.severity); if let s = finding.score { Text("punteggio \(s)").font(.caption).foregroundStyle(.secondary) }; Spacer(); Text(finding.id).font(.caption.monospaced()).foregroundStyle(.secondary) }
                Text(finding.title).font(.title3.weight(.semibold)).textSelection(.enabled)
                if !finding.path.isEmpty {
                    Text(finding.path.tilde).font(.callout.monospaced()).foregroundStyle(.secondary).textSelection(.enabled)
                }

                if let ai = finding.ai {
                    VStack(alignment: .leading, spacing: 6) {
                        Label("Analisi AI: \(ai.verdict.replacingOccurrences(of: "_", with: " ")) — rischio \(ai.risk)/100", systemImage: "sparkles").font(.headline)
                        Text(ai.explanation)
                        ForEach(ai.actions, id: \.self) { Label($0, systemImage: "arrow.right.circle").font(.callout) }
                    }
                    .padding(10).frame(maxWidth: .infinity, alignment: .leading)
                    .background(.purple.opacity(0.08), in: RoundedRectangle(cornerRadius: 8))
                }

                if !finding.details.isEmpty {
                    Text("Segnali").font(.headline)
                    ForEach(finding.details, id: \.self) { Label($0, systemImage: "smallcircle.filled.circle").font(.callout).textSelection(.enabled) }
                }
                if let h = finding.sha256 {
                    LabeledContent("SHA-256") { Text(h).font(.caption.monospaced()).textSelection(.enabled) }
                }
                if let e = finding.excerpt, !e.isEmpty {
                    Text("Estratto").font(.headline)
                    Text(e).font(.caption.monospaced()).textSelection(.enabled)
                        .padding(8).frame(maxWidth: .infinity, alignment: .leading)
                        .background(.quaternary.opacity(0.5), in: RoundedRectangle(cornerRadius: 6))
                }

                HStack {
                    if let p = finding.target ?? (finding.path.isEmpty ? nil : finding.path) {
                        Button { store.reveal(p) } label: { Label("Mostra nel Finder", systemImage: "folder") }
                    }
                    if let h = finding.sha256 {
                        Button { NSWorkspace.shared.open(URL(string: "https://www.virustotal.com/gui/file/\(h)")!) } label: { Label("Apri su VirusTotal", systemImage: "globe") }
                    }
                    Spacer()
                    if finding.removable {
                        Button(role: .destructive, action: onRemove) { Label("Metti in quarantena", systemImage: "archivebox") }
                            .disabled(store.running != nil)
                    } else if Finding.manualCategories.contains(finding.category) {
                        Text("Da risolvere a mano nelle Impostazioni di Sistema").font(.caption).foregroundStyle(.secondary)
                    }
                }
                .padding(.top, 6)
            }
            .padding(20)
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }
}

struct QuarantineView: View {
    @EnvironmentObject var store: Store
    var body: some View {
        if store.quarantine.isEmpty {
            ContentUnavailableView("Quarantena vuota", systemImage: "archivebox", description: Text("Gli elementi messi in quarantena compaiono qui e si possono ripristinare."))
        } else {
            List(store.quarantine) { e in
                HStack {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(e.original.tilde).font(.callout.monospaced())
                        Text("\(e.reason) · \(e.date)").font(.caption).foregroundStyle(.secondary)
                    }
                    Spacer()
                    Button("Mostra") { store.reveal(e.stored) }
                    Button("Ripristina") { store.restore([e.id]) }.disabled(store.running != nil)
                }
            }
        }
    }
}

// MARK: - Impostazioni

