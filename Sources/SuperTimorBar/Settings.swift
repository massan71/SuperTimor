import SwiftUI
import AppKit

/// Legge e scrive ~/.config/supertimor/config.json, lo stesso file usato dal comando `supertimor`
/// (scansioni, aggiornamenti e monitoraggio in tempo reale). Le chiavi sconosciute restano intatte.
@MainActor
final class ConfigFile: ObservableObject {
    static let sources: [(id: String, name: String, note: String)] = [
        ("kev", "CISA KEV", "vulnerabilità sfruttate attivamente"),
        ("apple", "Apple", "versioni di macOS ancora supportate"),
        ("nvd", "NVD", "CVE delle app installate"),
        ("osv", "OSV", "pacchetti pip e npm vulnerabili"),
        ("malwarebazaar", "MalwareBazaar", "hash di malware per macOS · chiave abuse.ch"),
        ("threatfox", "ThreatFox", "server di comando e controllo · chiave abuse.ch"),
        ("urlhaus", "URLhaus", "siti che distribuiscono malware · chiave abuse.ch"),
        ("yara", "Regole YARA", "Elastic protections-artifacts"),
        ("rules", "Regole SuperTimor", "regole per gli stealer aggiornate da GitHub"),
        ("rdap", "Età dei domini (RDAP)", "invia a rdap.org solo il nome del sito di provenienza dei download"),
    ]
    static let defaultTags = ["macOS", "AMOS", "AtomicStealer", "Poseidon", "Banshee", "Cthulhu", "MacSync", "Odyssey"]

    let url = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".config/supertimor/config.json")
    private var raw: [String: Any] = [:]
    private var saveTask: Task<Void, Never>?

    @Published var abusech = "" { didSet { changed() } }
    @Published var virustotal = "" { didSet { changed() } }
    @Published var otx = "" { didSet { changed() } }
    @Published var nvd = "" { didSet { changed() } }
    @Published var anthropic = "" { didSet { changed() } }
    @Published var aiProvider = "claude" { didSet { changed() } }
    @Published var aiModel = "" { didSet { changed() } }
    @Published var ollamaHost = "http://localhost:11434" { didSet { changed() } }
    @Published var tags = "" { didSet { changed() } }
    @Published var disabled: Set<String> = [] { didSet { changed() } }
    /// Quarantena automatica dei download ad alto rischio (letta dal monitoraggio a ogni controllo).
    @Published var autoQuarantine = false { didSet { changed() } }
    @Published var savedAt: Date?
    @Published var error: String?

    private var loading = false

    init() { load() }

    func load() {
        loading = true; defer { loading = false }
        raw = (try? Data(contentsOf: url)).flatMap { try? JSONSerialization.jsonObject(with: $0) as? [String: Any] } ?? [:]
        func str(_ k: String) -> String { raw[k] as? String ?? "" }
        abusech = str("abusech_auth_key"); virustotal = str("virustotal_api_key"); otx = str("otx_api_key")
        nvd = str("nvd_api_key"); anthropic = str("anthropic_api_key")
        aiProvider = str("ai_provider").isEmpty ? "claude" : str("ai_provider")
        aiModel = str("ai_model")
        ollamaHost = str("ollama_host").isEmpty ? "http://localhost:11434" : str("ollama_host")
        tags = ((raw["malwarebazaar_tags"] as? [String]) ?? Self.defaultTags).joined(separator: ", ")
        disabled = Set(raw["disabled_sources"] as? [String] ?? [])
        autoQuarantine = raw["auto_quarantine"] as? Bool ?? false
        // Migra le scelte AI salvate dalla versione 1.0 nelle preferenze dell'app.
        let d = UserDefaults.standard
        if raw["ai_provider"] == nil, let p = d.string(forKey: "aiProvider") { aiProvider = p }
        if raw["ai_model"] == nil, let m = d.string(forKey: "aiModel") { aiModel = m }
    }

    func binding(for source: String) -> Binding<Bool> {
        Binding(get: { !self.disabled.contains(source) },
                set: { on in if on { self.disabled.remove(source) } else { self.disabled.insert(source) } })
    }

    private func changed() {
        guard !loading else { return }
        saveTask?.cancel()
        saveTask = Task { [weak self] in
            try? await Task.sleep(for: .milliseconds(500))
            guard !Task.isCancelled else { return }
            self?.save()
        }
    }

    func save() {
        func put(_ k: String, _ v: String) { raw[k] = v.trimmingCharacters(in: .whitespacesAndNewlines) }
        put("abusech_auth_key", abusech); put("virustotal_api_key", virustotal); put("otx_api_key", otx)
        put("nvd_api_key", nvd); put("anthropic_api_key", anthropic)
        put("ai_provider", aiProvider); put("ai_model", aiModel); put("ollama_host", ollamaHost)
        raw["malwarebazaar_tags"] = tags.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
        raw["auto_quarantine"] = autoQuarantine
        raw["disabled_sources"] = Self.sources.map(\.id).filter { disabled.contains($0) }
        do {
            let fm = FileManager.default
            try fm.createDirectory(at: url.deletingLastPathComponent(), withIntermediateDirectories: true,
                                   attributes: [.posixPermissions: 0o700])
            let data = try JSONSerialization.data(withJSONObject: raw, options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes])
            try data.write(to: url, options: .atomic)
            // Contiene chiavi API: leggibile solo dall'utente.
            try fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: url.path)
            savedAt = Date(); error = nil
        } catch {
            self.error = "Impossibile salvare le impostazioni: \(error.localizedDescription)"
        }
    }
}

// MARK: - Finestra Impostazioni

struct SettingsView: View {
    @EnvironmentObject var store: Store
    @EnvironmentObject var config: ConfigFile

    var body: some View {
        TabView {
            general.tabItem { Label("Generale", systemImage: "gearshape") }
            ai.tabItem { Label("Analisi AI", systemImage: "sparkles") }
            sources.tabItem { Label("Fonti", systemImage: "antenna.radiowaves.left.and.right") }
        }
        .frame(width: 540, height: 520)
        .onAppear { store.reload(); config.load() }
    }

    // MARK: Generale

    var general: some View {
        Form {
            Section("Protezione") {
                Toggle("Protezione in tempo reale", isOn: Binding(get: { store.watchRunning }, set: { store.setWatch($0) }))
                    .disabled(store.running != nil)
                Text("Controlla in continuo le cartelle di avvio automatico, Download e Applicazioni, e ogni 2 minuti processi e connessioni. Avvisa con una notifica.")
                    .font(.caption).foregroundStyle(.secondary)
            }
            Section("Download") {
                Toggle("Metti in quarantena i download ad alto rischio", isOn: $config.autoQuarantine)
                    .disabled(!store.watchRunning && !config.autoQuarantine)
                Text(store.watchRunning
                     ? "Appena un file in Download o sulla Scrivania risulta a rischio ALTO viene spostato in quarantena, prima che tu lo apra. Nulla viene cancellato: puoi ripristinarlo dalla notifica o dalla scheda Quarantena, e da quel momento non verrà più spostato."
                     : "Funziona solo con la protezione in tempo reale attiva.")
                    .font(.caption).foregroundStyle(.secondary)
            }
            Section("Informazioni") {
                LabeledContent("Versione", value: Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "—")
                LabeledContent("Comando", value: store.cli?.tilde ?? "non trovato")
                LabeledContent("Impostazioni salvate in", value: config.url.path.tilde)
            }
            footer
        }
        .formStyle(.grouped)
    }

    // MARK: AI

    var ai: some View {
        Form {
            Section("Provider") {
                Picker("Provider", selection: $config.aiProvider) {
                    Text("Claude (online)").tag("claude")
                    Text("Ollama (sul tuo Mac)").tag("ollama")
                }
                .pickerStyle(.radioGroup)
                TextField("Modello", text: $config.aiModel,
                          prompt: Text(config.aiProvider == "ollama" ? "vuoto = il primo modello installato" : "claude-opus-5-5"))
            }
            if config.aiProvider == "ollama" {
                Section("Ollama") {
                    TextField("Indirizzo", text: $config.ollamaHost, prompt: Text("http://localhost:11434"))
                    Text("Serve Ollama in esecuzione con almeno un modello (es. `ollama pull qwen2.5`). Con un indirizzo locale i dati non escono dal Mac.")
                        .font(.caption).foregroundStyle(.secondary)
                }
            } else {
                Section("Claude") {
                    SecureField("Chiave API", text: $config.anthropic, prompt: Text("sk-ant-…"))
                    Text("Facoltativa se hai già fatto `ant auth login` nel Terminale. L'uso dell'API è a pagamento. A Claude arrivano solo metadati ed estratti delle voci segnalate, con nome utente, email e segreti oscurati.")
                        .font(.caption).foregroundStyle(.secondary)
                    Link("Crea una chiave nella Claude Console", destination: URL(string: "https://platform.claude.com/settings/keys")!)
                        .font(.caption)
                }
            }
            footer
        }
        .formStyle(.grouped)
    }

    // MARK: Fonti

    var sources: some View {
        Form {
            Section("Fonti delle minacce") {
                ForEach(ConfigFile.sources, id: \.id) { s in
                    Toggle(isOn: config.binding(for: s.id)) {
                        VStack(alignment: .leading, spacing: 1) {
                            Text(s.name)
                            Text(s.note).font(.caption).foregroundStyle(.secondary)
                        }
                    }
                }
            }
            Section {
                key("abuse.ch Auth-Key", $config.abusech, needed: "MalwareBazaar, ThreatFox e URLhaus",
                    link: "https://auth.abuse.ch/")
                TextField("Tag MalwareBazaar", text: $config.tags, prompt: Text(ConfigFile.defaultTags.joined(separator: ", ")))
            } header: { Text("abuse.ch (gratuita)") }
            Section {
                key("VirusTotal", $config.virustotal, needed: "controllo online degli hash (scansione con --online)",
                    link: "https://www.virustotal.com/gui/my-apikey")
                key("AlienVault OTX", $config.otx, needed: "controllo online degli hash",
                    link: "https://otx.alienvault.com/settings")
                key("NVD", $config.nvd, needed: "aggiornamenti CVE più veloci (facoltativa)",
                    link: "https://nvd.nist.gov/developers/request-an-api-key")
            } header: { Text("Altre chiavi (gratuite)") }
            Section {
                HStack {
                    Button("Aggiorna fonti ora") { config.save(); store.update() }
                        .disabled(store.running != nil)
                    if store.running != nil {
                        ProgressView().controlSize(.small)
                        Text(store.progress).font(.caption).foregroundStyle(.secondary).lineLimit(1)
                    }
                }
            }
            footer
        }
        .formStyle(.grouped)
    }

    func key(_ title: String, _ text: Binding<String>, needed: String, link: String) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            SecureField(title, text: text, prompt: Text("non impostata"))
            HStack(spacing: 4) {
                Text("Serve per: \(needed).").foregroundStyle(.secondary)
                Link("Ottienila", destination: URL(string: link)!)
            }
            .font(.caption)
        }
    }

    @ViewBuilder var footer: some View {
        if let e = config.error {
            Text(e).font(.caption).foregroundStyle(.red)
        } else if config.savedAt != nil {
            Label("Salvate automaticamente", systemImage: "checkmark.circle").font(.caption).foregroundStyle(.secondary)
        }
    }
}
