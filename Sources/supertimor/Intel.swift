import Foundation

// MARK: - HTTP sincrono (sufficiente per una CLI)

struct HTTPResult { let status: Int; let data: Data; let error: String? }

private final class ResultBox { var r = HTTPResult(status: 0, data: Data(), error: "nessuna risposta") }

func http(_ url: String, method: String = "GET", headers: [String: String] = [:],
          body: Data? = nil, timeout: TimeInterval = 60) -> HTTPResult {
    guard let u = URL(string: url) else { return HTTPResult(status: 0, data: Data(), error: "URL non valido") }
    var req = URLRequest(url: u, timeoutInterval: timeout)
    req.httpMethod = method
    req.httpBody = body
    req.setValue("supertimor/\(version)", forHTTPHeaderField: "User-Agent")
    headers.forEach { req.setValue($1, forHTTPHeaderField: $0) }
    let sem = DispatchSemaphore(value: 0)
    let box = ResultBox()
    URLSession.shared.dataTask(with: req) { data, resp, err in
        box.r = HTTPResult(status: (resp as? HTTPURLResponse)?.statusCode ?? 0, data: data ?? Data(),
                           error: err?.localizedDescription)
        sem.signal()
    }.resume()
    sem.wait()
    return box.r
}

func formBody(_ fields: [String: String]) -> Data {
    var allowed = CharacterSet.alphanumerics; allowed.insert(charactersIn: "-._~")
    return fields.map { "\($0)=\($1.addingPercentEncoding(withAllowedCharacters: allowed) ?? "")" }
        .joined(separator: "&").data(using: .utf8)!
}

func jsonObject(_ d: Data) -> Any? { try? JSONSerialization.jsonObject(with: d) }

// MARK: - Inventario software (usato da NVD/OSV e dai controlli delle app)

struct AppInfo: Codable { let name: String; let bundleID: String; let version: String; let path: String }

enum Inventory {
    static func apps() -> [AppInfo] {
        var out: [AppInfo] = []
        let fm = FileManager.default
        for dir in ["/Applications", Paths.home.appendingPathComponent("Applications").path] {
            guard let items = try? fm.contentsOfDirectory(atPath: dir) else { continue }
            var candidates: [String] = []
            for i in items {
                let p = (dir as NSString).appendingPathComponent(i)
                if i.hasSuffix(".app") { candidates.append(p) }
                else if let sub = try? fm.contentsOfDirectory(atPath: p) {
                    candidates += sub.filter { $0.hasSuffix(".app") }.map { (p as NSString).appendingPathComponent($0) }
                }
            }
            for p in candidates {
                let plist = loadPlist(URL(fileURLWithPath: p).appendingPathComponent("Contents/Info.plist")) ?? [:]
                out.append(AppInfo(name: (p as NSString).lastPathComponent.replacingOccurrences(of: ".app", with: ""),
                                   bundleID: plist["CFBundleIdentifier"] as? String ?? "",
                                   version: plist["CFBundleShortVersionString"] as? String ?? "",
                                   path: p))
            }
        }
        return out
    }

    static var macOSVersion: String { sh(["sw_vers", "-productVersion"]).out.trimmingCharacters(in: .whitespacesAndNewlines) }

    struct Package: Codable { let ecosystem: String; let name: String; let version: String }

    /// Pacchetti globali Python (pip) e Node (npm), verificabili con OSV.
    static func packages() -> [Package] {
        var out: [Package] = []
        let pip = sh(["python3", "-m", "pip", "list", "--format=json", "--disable-pip-version-check"], timeout: 60)
        if let arr = jsonObject(Data(pip.out.utf8)) as? [[String: Any]] {
            out += arr.compactMap { d in
                guard let n = d["name"] as? String, let v = d["version"] as? String else { return nil }
                return Package(ecosystem: "PyPI", name: n, version: v)
            }
        }
        let npm = sh(["npm", "ls", "-g", "--json", "--depth=0"], timeout: 60)
        if let deps = (jsonObject(Data(npm.out.utf8)) as? [String: Any])?["dependencies"] as? [String: Any] {
            for (n, v) in deps {
                if let ver = (v as? [String: Any])?["version"] as? String { out.append(Package(ecosystem: "npm", name: n, version: ver)) }
            }
        }
        return out
    }
}

/// Mappa bundle ID → CPE (vendor:product) per le app più diffuse, usata con NVD.
let cpeMap: [String: (String, String, String)] = [
    "com.google.Chrome": ("a", "google", "chrome"),
    "org.mozilla.firefox": ("a", "mozilla", "firefox"),
    "com.microsoft.edgemac": ("a", "microsoft", "edge_chromium"),
    "com.brave.Browser": ("a", "brave", "brave"),
    "com.operasoftware.Opera": ("a", "opera", "opera_browser"),
    "com.apple.Safari": ("a", "apple", "safari"),
    "us.zoom.xos": ("a", "zoom", "meetings"),
    "com.tinyspeck.slackmacgap": ("a", "slack", "slack"),
    "com.microsoft.teams2": ("a", "microsoft", "teams"),
    "org.videolan.vlc": ("a", "videolan", "vlc_media_player"),
    "com.adobe.Reader": ("a", "adobe", "acrobat_reader_dc"),
    "com.microsoft.VSCode": ("a", "microsoft", "visual_studio_code"),
    "com.docker.docker": ("a", "docker", "desktop"),
    "org.whispersystems.signal-desktop": ("a", "signal", "signal-desktop"),
    "com.getdropbox.dropbox": ("a", "dropbox", "dropbox"),
    "com.vmware.fusion": ("a", "vmware", "fusion"),
    "com.parallels.desktop.console": ("a", "parallels", "parallels_desktop"),
    "org.wireshark.Wireshark": ("a", "wireshark", "wireshark"),
    "com.googlecode.iterm2": ("a", "iterm2", "iterm2"),
    "com.1password.1password": ("a", "1password", "1password"),
    "org.keepassxc.keepassxc": ("a", "keepassxc", "keepassxc"),
    "org.libreoffice.script": ("a", "libreoffice", "libreoffice"),
    "com.anydesk.anydeskmacos": ("a", "anydesk", "anydesk"),
    "com.teamviewer.TeamViewer": ("a", "teamviewer", "teamviewer"),
    "com.cisco.secureclient.gui": ("a", "cisco", "secure_client"),
    "net.whatsapp.WhatsApp": ("a", "whatsapp", "whatsapp_desktop"),
    "ru.keepcoder.Telegram": ("a", "telegram", "telegram_desktop"),
    "org.gimp.gimp-2.10": ("a", "gimp", "gimp"),
    "com.microsoft.Word": ("a", "microsoft", "office"),
    "com.openvpn.client.app": ("a", "openvpn", "openvpn_connect"),
    "net.tunnelblick.tunnelblick": ("a", "tunnelblick_project", "tunnelblick"),
    "com.postmanlabs.mac": ("a", "postman", "postman"),
    "com.jetbrains.intellij": ("a", "jetbrains", "intellij_idea"),
    "notion.id": ("a", "notion", "notion"),
    "com.hnc.Discord": ("a", "discord", "discord"),
]

// MARK: - Database locale delle informazioni sulle minacce

struct KEVEntry: Codable { let cve: String; let vendor: String; let product: String; let name: String; let added: String; let ransomware: Bool }
struct VulnHit: Codable { let id: String; let score: Double?; let summary: String; var kev: Bool }
struct VulnResult: Codable { let subject: String; let version: String; var vulns: [VulnHit] }
struct AppleStatus: Codable { let current: String; let latestSameMajor: String?; let latestOverall: String?; let source: String }

struct IntelMeta: Codable { var updated: [String: String] = [:]; var counts: [String: Int] = [:]; var errors: [String: String] = [:] }

final class IntelDB {
    var hashes: [String: String] = [:]       // sha256 → descrizione
    var domains: [String: String] = [:]      // dominio → descrizione
    var ips: [String: String] = [:]          // ip → descrizione
    var kev: [KEVEntry] = []
    var vulns: [VulnResult] = []
    var apple: AppleStatus?
    var meta = IntelMeta()

    static let dir = Paths.cacheDir.appendingPathComponent("intel")
    static var yaraDir: URL { dir.appendingPathComponent("yara") }

    static func load() -> IntelDB {
        let db = IntelDB()
        func read<T: Decodable>(_ name: String, _ t: T.Type) -> T? {
            (try? Data(contentsOf: dir.appendingPathComponent(name))).flatMap { try? JSONDecoder().decode(T.self, from: $0) }
        }
        for f in ["malwarebazaar.json", "threatfox_hashes.json", "local_hashes.json"] {
            db.hashes.merge(read(f, [String: String].self) ?? [:]) { a, _ in a }
        }
        db.domains = (read("domains.json", [String: String].self) ?? [:]).filter { !SharedHosts.contains($0.key) }
        db.ips = read("ips.json", [String: String].self) ?? [:]
        db.kev = read("kev.json", [KEVEntry].self) ?? []
        db.vulns = (read("nvd.json", [VulnResult].self) ?? []) + (read("osv.json", [VulnResult].self) ?? [])
        db.apple = read("apple.json", AppleStatus.self)
        db.meta = read("meta.json", IntelMeta.self) ?? IntelMeta()
        // Hash di test EICAR, sempre presente: utile per verificare che lo scanner funzioni.
        db.hashes["275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"] = "EICAR test file (innocuo)"
        return db
    }

    static func save<T: Encodable>(_ name: String, _ v: T) {
        Paths.ensure(dir)
        let enc = JSONEncoder(); enc.outputFormatting = [.sortedKeys]
        try? enc.encode(v).write(to: dir.appendingPathComponent(name), options: .atomic)
    }

    var isEmpty: Bool { meta.updated.isEmpty }
}

// MARK: - Aggiornamento delle fonti

enum Updater {
    static let allSources = ["kev", "apple", "nvd", "osv", "malwarebazaar", "threatfox", "urlhaus", "yara", "rules"]

    static func run(config: Config, only: Set<String>?) {
        Paths.ensure(IntelDB.dir)
        var meta = IntelDB.load().meta
        var domains = (try? Data(contentsOf: IntelDB.dir.appendingPathComponent("domains.json")))
            .flatMap { try? JSONDecoder().decode([String: String].self, from: $0) } ?? [:]
        var ips = (try? Data(contentsOf: IntelDB.dir.appendingPathComponent("ips.json")))
            .flatMap { try? JSONDecoder().decode([String: String].self, from: $0) } ?? [:]
        var kev: [KEVEntry] = IntelDB.load().kev

        for src in allSources {
            if let only, !only.contains(src) { continue }
            guard config.enabled(src) else { print("  [\(src)] disattivata nella configurazione"); continue }
            log("Aggiorno \(src)…")
            let result: Result<Int, UpdateError>
            switch src {
            case "kev": result = updateKEV().map { kev = $0; return $0.count }
            case "apple": result = updateApple()
            case "nvd": result = updateNVD(apiKey: config.nvd_api_key, kev: kev)
            case "osv": result = updateOSV()
            case "malwarebazaar": result = updateMalwareBazaar(key: config.abusech_auth_key, tags: config.malwarebazaar_tags ?? ["macOS", "AMOS", "AtomicStealer", "Poseidon", "Banshee", "Cthulhu"])
            case "threatfox": result = updateThreatFox(key: config.abusech_auth_key, domains: &domains, ips: &ips)
            case "urlhaus": result = updateURLhaus(key: config.abusech_auth_key, domains: &domains, ips: &ips)
            case "yara": result = updateYARA()
            case "rules": result = BuiltinRules.update()
            default: continue
            }
            switch result {
            case .success(let n):
                meta.updated[src] = isoNow(); meta.counts[src] = n; meta.errors[src] = nil
                print("  [\(src)] ok: \(n) elementi")
            case .failure(let e):
                meta.errors[src] = e.message
                print("  [\(src)] non aggiornata: \(e.message)")
            }
        }
        IntelDB.save("domains.json", domains)
        IntelDB.save("ips.json", ips)
        IntelDB.save("meta.json", meta)
    }

    struct UpdateError: Error { let message: String }

    // CISA Known Exploited Vulnerabilities: vulnerabilità sfruttate attivamente.
    static func updateKEV() -> Result<[KEVEntry], UpdateError> {
        let r = http("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")
        guard r.status == 200, let obj = jsonObject(r.data) as? [String: Any],
              let arr = obj["vulnerabilities"] as? [[String: Any]] else { return .failure(.init(message: "HTTP \(r.status) \(r.error ?? "")")) }
        let list = arr.map { d in
            KEVEntry(cve: d["cveID"] as? String ?? "", vendor: d["vendorProject"] as? String ?? "",
                     product: d["product"] as? String ?? "", name: d["vulnerabilityName"] as? String ?? "",
                     added: d["dateAdded"] as? String ?? "", ransomware: (d["knownRansomwareCampaignUse"] as? String) == "Known")
        }
        IntelDB.save("kev.json", list)
        return .success(list)
    }

    // Apple: ultime versioni di macOS pubblicate (gdmf) con ripiego sulla pagina delle note di sicurezza.
    static func updateApple() -> Result<Int, UpdateError> {
        let current = Inventory.macOSVersion
        let major = current.split(separator: ".").first.map(String.init) ?? ""
        var versions: [String] = []
        var source = "gdmf.apple.com"
        let r = http("https://gdmf.apple.com/v2/pmv")
        if r.status == 200, let obj = jsonObject(r.data) as? [String: Any] {
            for key in ["PublicAssetSets", "AssetSets"] {
                if let sets = (obj[key] as? [String: Any])?["macOS"] as? [[String: Any]] {
                    versions += sets.compactMap { $0["ProductVersion"] as? String }
                }
            }
        }
        if versions.isEmpty {
            source = "support.apple.com/100100"
            let page = http("https://support.apple.com/en-us/100100")
            let html = String(decoding: page.data, as: UTF8.self)
            let rx = try! NSRegularExpression(pattern: #"macOS [A-Z][a-z]+(?: [A-Z][a-z]+)? (\d+(?:\.\d+){0,2})"#)
            for m in rx.matches(in: html, range: NSRange(html.startIndex..., in: html)) {
                if let rr = Range(m.range(at: 1), in: html) { versions.append(String(html[rr])) }
            }
        }
        guard !versions.isEmpty else { return .failure(.init(message: "nessuna versione trovata (HTTP \(r.status))")) }
        let sameMajor = versions.filter { $0.split(separator: ".").first.map(String.init) == major }.max(by: versionLess)
        let status = AppleStatus(current: current, latestSameMajor: sameMajor, latestOverall: versions.max(by: versionLess), source: source)
        IntelDB.save("apple.json", status)
        return .success(versions.count)
    }

    // NVD: CVE pubblicate negli ultimi 120 giorni per macOS e per le app note, confrontate con la versione installata.
    static func updateNVD(apiKey: String?, kev: [KEVEntry]) -> Result<Int, UpdateError> {
        let kevSet = Set(kev.map(\.cve))
        var targets: [(subject: String, part: String, vendor: String, product: String, version: String)] = [
            ("macOS", "o", "apple", "macos", Inventory.macOSVersion)
        ]
        for app in Inventory.apps() {
            if let (p, v, pr) = cpeMap[app.bundleID], !app.version.isEmpty {
                targets.append((app.name, p, v, pr, app.version))
            }
        }
        let fmt = ISO8601DateFormatter(); fmt.formatOptions = [.withInternetDateTime]
        let end = Date(), start = end.addingTimeInterval(-119 * 86400)
        var headers: [String: String] = [:]
        if let k = apiKey, !k.isEmpty { headers["apiKey"] = k }
        let pause: UInt32 = headers.isEmpty ? 6_500_000 : 700_000   // rispetta i limiti di frequenza NVD
        var results: [VulnResult] = []
        var errors = 0
        for (i, t) in targets.enumerated() {
            if i > 0 { usleep(pause) }
            log("  NVD \(i + 1)/\(targets.count): \(t.subject) \(t.version)")
            var comps = URLComponents(string: "https://services.nvd.nist.gov/rest/json/cves/2.0")!
            comps.queryItems = [
                URLQueryItem(name: "virtualMatchString", value: "cpe:2.3:\(t.part):\(t.vendor):\(t.product)"),
                URLQueryItem(name: "pubStartDate", value: fmt.string(from: start)),
                URLQueryItem(name: "pubEndDate", value: fmt.string(from: end)),
                URLQueryItem(name: "resultsPerPage", value: "2000"),
            ]
            let r = http(comps.url!.absoluteString, headers: headers, timeout: 90)
            guard r.status == 200, let obj = jsonObject(r.data) as? [String: Any],
                  let items = obj["vulnerabilities"] as? [[String: Any]] else { errors += 1; continue }
            var hits: [VulnHit] = []
            for it in items {
                guard let cve = it["cve"] as? [String: Any], let id = cve["id"] as? String else { continue }
                guard affects(cve, vendor: t.vendor, product: t.product, version: t.version) else { continue }
                let desc = ((cve["descriptions"] as? [[String: Any]])?.first { $0["lang"] as? String == "en" }?["value"] as? String) ?? ""
                hits.append(VulnHit(id: id, score: cvss(cve), summary: String(desc.prefix(300)), kev: kevSet.contains(id)))
            }
            results.append(VulnResult(subject: t.subject, version: t.version, vulns: hits))
        }
        if results.isEmpty && errors > 0 { return .failure(.init(message: "NVD non raggiungibile o limite di richieste")) }
        IntelDB.save("nvd.json", results)
        return .success(results.reduce(0) { $0 + $1.vulns.count })
    }

    private static func cvss(_ cve: [String: Any]) -> Double? {
        let m = cve["metrics"] as? [String: Any] ?? [:]
        for k in ["cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"] {
            if let arr = m[k] as? [[String: Any]], let d = arr.first?["cvssData"] as? [String: Any],
               let s = d["baseScore"] as? Double { return s }
        }
        return nil
    }

    /// Verifica se le configurazioni CPE della CVE includono la versione installata.
    static func affects(_ cve: [String: Any], vendor: String, product: String, version: String) -> Bool {
        let prefix = ":\(vendor):\(product):"
        for conf in cve["configurations"] as? [[String: Any]] ?? [] {
            for node in conf["nodes"] as? [[String: Any]] ?? [] {
                for m in node["cpeMatch"] as? [[String: Any]] ?? [] {
                    guard m["vulnerable"] as? Bool == true, let crit = m["criteria"] as? String, crit.contains(prefix) else { continue }
                    let parts = crit.split(separator: ":", omittingEmptySubsequences: false)
                    let critVer = parts.count > 5 ? String(parts[5]) : "*"
                    if critVer != "*" && critVer != "-" { if critVer == version { return true } else { continue } }
                    var ok = true
                    if let s = m["versionStartIncluding"] as? String { ok = ok && !versionLess(version, s) }
                    if let s = m["versionStartExcluding"] as? String { ok = ok && versionLess(s, version) }
                    if let e = m["versionEndExcluding"] as? String { ok = ok && versionLess(version, e) }
                    if let e = m["versionEndIncluding"] as? String { ok = ok && !versionLess(e, version) }
                    let hasRange = ["versionStartIncluding", "versionStartExcluding", "versionEndExcluding", "versionEndIncluding"].contains { m[$0] != nil }
                    if ok && hasRange { return true }
                }
            }
        }
        return false
    }

    // OSV: vulnerabilità dei pacchetti Python/Node installati globalmente.
    static func updateOSV() -> Result<Int, UpdateError> {
        let pkgs = Inventory.packages()
        guard !pkgs.isEmpty else { IntelDB.save("osv.json", [VulnResult]()); return .success(0) }
        var results: [VulnResult] = []
        for chunk in stride(from: 0, to: pkgs.count, by: 500).map({ Array(pkgs[$0..<min($0 + 500, pkgs.count)]) }) {
            let queries = chunk.map { ["package": ["name": $0.name, "ecosystem": $0.ecosystem], "version": $0.version] }
            let body = try! JSONSerialization.data(withJSONObject: ["queries": queries])
            let r = http("https://api.osv.dev/v1/querybatch", method: "POST", headers: ["Content-Type": "application/json"], body: body)
            guard r.status == 200, let obj = jsonObject(r.data) as? [String: Any],
                  let res = obj["results"] as? [[String: Any]] else { return .failure(.init(message: "HTTP \(r.status)")) }
            for (p, item) in zip(chunk, res) {
                let ids = (item["vulns"] as? [[String: Any]] ?? []).compactMap { $0["id"] as? String }
                if !ids.isEmpty {
                    results.append(VulnResult(subject: "\(p.ecosystem): \(p.name)", version: p.version,
                                              vulns: ids.map { VulnHit(id: $0, score: nil, summary: "", kev: false) }))
                }
            }
        }
        IntelDB.save("osv.json", results)
        return .success(results.reduce(0) { $0 + $1.vulns.count })
    }

    // MalwareBazaar (abuse.ch): hash di campioni malware per macOS.
    static func updateMalwareBazaar(key: String?, tags: [String]) -> Result<Int, UpdateError> {
        guard let key, !key.isEmpty else { return .failure(.init(message: "manca abusech_auth_key (gratuita su auth.abuse.ch)")) }
        var hashes: [String: String] = [:]
        for tag in tags {
            let r = http("https://mb-api.abuse.ch/api/v1/", method: "POST",
                         headers: ["Auth-Key": key, "Content-Type": "application/x-www-form-urlencoded"],
                         body: formBody(["query": "get_taginfo", "tag": tag, "limit": "1000"]))
            guard r.status == 200, let obj = jsonObject(r.data) as? [String: Any] else { continue }
            for d in obj["data"] as? [[String: Any]] ?? [] {
                if let h = d["sha256_hash"] as? String {
                    hashes[h.lowercased()] = "MalwareBazaar: \(d["signature"] as? String ?? tag) (\(d["file_name"] as? String ?? "?"))"
                }
            }
        }
        guard !hashes.isEmpty else { return .failure(.init(message: "nessun dato ricevuto (chiave non valida?)")) }
        IntelDB.save("malwarebazaar.json", hashes)
        return .success(hashes.count)
    }

    // ThreatFox (abuse.ch): IOC recenti; hash macOS e server C2 (domini/IP).
    static func updateThreatFox(key: String?, domains: inout [String: String], ips: inout [String: String]) -> Result<Int, UpdateError> {
        guard let key, !key.isEmpty else { return .failure(.init(message: "manca abusech_auth_key")) }
        let body = try! JSONSerialization.data(withJSONObject: ["query": "get_iocs", "days": 7])
        let r = http("https://threatfox-api.abuse.ch/api/v1/", method: "POST",
                     headers: ["Auth-Key": key, "Content-Type": "application/json"], body: body, timeout: 120)
        guard r.status == 200, let obj = jsonObject(r.data) as? [String: Any],
              let data = obj["data"] as? [[String: Any]] else { return .failure(.init(message: "HTTP \(r.status)")) }
        var hashes: [String: String] = [:]
        domains = domains.filter { !$0.value.hasPrefix("ThreatFox") }
        ips = ips.filter { !$0.value.hasPrefix("ThreatFox") }
        for d in data {
            guard let ioc = d["ioc"] as? String, let type = d["ioc_type"] as? String else { continue }
            let malware = d["malware"] as? String ?? ""
            let label = "ThreatFox: \(d["malware_printable"] as? String ?? malware) (\(d["threat_type"] as? String ?? ""))"
            let isMac = malware.hasPrefix("osx.") || ((d["tags"] as? [String]) ?? []).contains { $0.lowercased().contains("mac") }
            switch type {
            case "sha256_hash" where isMac: hashes[ioc.lowercased()] = label
            case "domain": domains[ioc.lowercased()] = label
            case "url": if let h = URL(string: ioc)?.host { domains[h.lowercased()] = label }
            case "ip:port": ips[String(ioc.split(separator: ":").first ?? "")] = label
            default: break
            }
        }
        IntelDB.save("threatfox_hashes.json", hashes)
        return .success(data.count)
    }

    // URLhaus (abuse.ch): host che distribuiscono malware.
    static func updateURLhaus(key: String?, domains: inout [String: String], ips: inout [String: String]) -> Result<Int, UpdateError> {
        guard let key, !key.isEmpty else { return .failure(.init(message: "manca abusech_auth_key")) }
        let r = http("https://urlhaus-api.abuse.ch/v1/urls/recent/", method: "POST", headers: ["Auth-Key": key], timeout: 120)
        guard r.status == 200, let obj = jsonObject(r.data) as? [String: Any],
              let urls = obj["urls"] as? [[String: Any]] else { return .failure(.init(message: "HTTP \(r.status)")) }
        domains = domains.filter { !$0.value.hasPrefix("URLhaus") }
        ips = ips.filter { !$0.value.hasPrefix("URLhaus") }
        for u in urls {
            guard let host = (u["host"] as? String)?.lowercased() else { continue }
            let label = "URLhaus: \(u["threat"] as? String ?? "malware_download")"
            if host.range(of: #"^\d+\.\d+\.\d+\.\d+$"#, options: .regularExpression) != nil { ips[host] = label } else { domains[host] = label }
        }
        return .success(urls.count)
    }

    // Regole YARA pubbliche per macOS (Elastic protections-artifacts).
    static func updateYARA() -> Result<Int, UpdateError> {
        let r = http("https://api.github.com/repos/elastic/protections-artifacts/contents/yara/rules",
                     headers: ["Accept": "application/vnd.github+json"])
        guard r.status == 200, let arr = jsonObject(r.data) as? [[String: Any]] else { return .failure(.init(message: "GitHub HTTP \(r.status)")) }
        Paths.ensure(IntelDB.yaraDir)
        var n = 0
        for f in arr {
            guard let name = f["name"] as? String, name.hasPrefix("MacOS_"), name.hasSuffix(".yar"),
                  let url = f["download_url"] as? String else { continue }
            let d = http(url)
            if d.status == 200 { try? d.data.write(to: IntelDB.yaraDir.appendingPathComponent(name)); n += 1 }
        }
        return n > 0 ? .success(n) : .failure(.init(message: "nessuna regola scaricata"))
    }
}

// MARK: - Ricerche online facoltative (solo hash dei file già segnalati)

enum OnlineLookup {
    static func virusTotal(_ sha: String, key: String) -> String? {
        let r = http("https://www.virustotal.com/api/v3/files/\(sha)", headers: ["x-apikey": key])
        if r.status == 404 { return "VirusTotal: hash sconosciuto" }
        guard r.status == 200, let obj = jsonObject(r.data) as? [String: Any],
              let attrs = (obj["data"] as? [String: Any])?["attributes"] as? [String: Any],
              let stats = attrs["last_analysis_stats"] as? [String: Int] else { return nil }
        let label = (attrs["popular_threat_classification"] as? [String: Any])?["suggested_threat_label"] as? String
        return "VirusTotal: \(stats["malicious"] ?? 0) motori su \(stats.values.reduce(0, +)) lo rilevano" + (label.map { " (\($0))" } ?? "")
    }

    static func otx(_ sha: String, key: String) -> String? {
        let r = http("https://otx.alienvault.com/api/v1/indicators/file/\(sha)/general", headers: ["X-OTX-API-KEY": key])
        guard r.status == 200, let obj = jsonObject(r.data) as? [String: Any] else { return nil }
        let pulses = ((obj["pulse_info"] as? [String: Any])?["count"] as? Int) ?? 0
        return pulses > 0 ? "OTX: presente in \(pulses) report di minacce" : "OTX: nessun report"
    }
}

// MARK: - Confronto versioni

func versionLess(_ a: String, _ b: String) -> Bool {
    let pa = a.split(whereSeparator: { !$0.isNumber }).compactMap { Int($0) }
    let pb = b.split(whereSeparator: { !$0.isNumber }).compactMap { Int($0) }
    for i in 0..<max(pa.count, pb.count) {
        let x = i < pa.count ? pa[i] : 0, y = i < pb.count ? pb[i] : 0
        if x != y { return x < y }
    }
    return false
}

/// Siti usati da tutti, dove chiunque può pubblicare. ThreatFox e URLhaus ne elencano singole pagine malevole:
/// segnalare l'intero sito renderebbe sospetto ogni download da GitHub o Google Drive. Vale solo il nome esatto:
/// un sottodominio assegnato a un utente (qualcuno.pages.dev, bucket.s3.amazonaws.com) resta nell'elenco.
enum SharedHosts {
    static let names: Set<String> = [
        "github.com", "raw.githubusercontent.com", "objects.githubusercontent.com", "release-assets.githubusercontent.com",
        "codeload.github.com", "gist.github.com", "gist.githubusercontent.com", "user-images.githubusercontent.com", "github.io",
        "gitlab.com", "bitbucket.org", "codeberg.org", "sourceforge.net", "downloads.sourceforge.net", "huggingface.co",
        "npmjs.com", "registry.npmjs.org", "pypi.org", "files.pythonhosted.org", "cdn.jsdelivr.net", "unpkg.com", "cdnjs.cloudflare.com",
        "google.com", "drive.google.com", "docs.google.com", "sites.google.com", "drive.usercontent.google.com", "storage.googleapis.com",
        "firebasestorage.googleapis.com", "script.google.com", "calendar.google.com", "youtube.com", "bing.com",
        "dropbox.com", "dl.dropboxusercontent.com", "onedrive.live.com", "1drv.ms", "box.com", "icloud.com", "mega.nz", "mediafire.com",
        "wetransfer.com", "we.tl", "archive.org", "s3.amazonaws.com", "amazonaws.com", "blob.core.windows.net",
        "t.me", "telegram.org", "telegram.me", "api.telegram.org", "telegra.ph", "discord.com", "discord.gg", "cdn.discordapp.com",
        "media.discordapp.net", "discordapp.com", "slack.com", "files.slack.com", "steamcommunity.com", "whatsapp.com",
        "pastebin.com", "paste.ee", "rentry.co", "hastebin.com", "notion.so", "notion.site", "medium.com", "wordpress.com", "blogspot.com",
        "apple.com", "microsoft.com", "download.microsoft.com", "cloudflare.com", "cloudflare-dns.com", "wikipedia.org",
        "x.com", "twitter.com", "facebook.com", "instagram.com", "linkedin.com", "reddit.com", "bit.ly", "tinyurl.com", "t.co",
        "claude.ai", "chatgpt.com", "chat.openai.com",
    ]
    static func contains(_ host: String) -> Bool {
        let h = host.lowercased()
        return names.contains(h) || (h.hasPrefix("www.") && names.contains(String(h.dropFirst(4))))
    }
}
