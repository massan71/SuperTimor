import Foundation
import CryptoKit

// MARK: - Regole sui testi (script, comandi, plist, profili shell)

struct PatternRule {
    let regex: NSRegularExpression
    let weight: Int
    let description: String

    init(_ pattern: String, _ weight: Int, _ description: String, caseSensitive: Bool = false) {
        regex = try! NSRegularExpression(pattern: pattern, options: caseSensitive ? [] : [.caseInsensitive])
        self.weight = weight
        self.description = description
    }
}

struct PatternHit { let weight: Int; let description: String; let snippet: String }

enum Heuristics {
    static let textRules: [PatternRule] = [
        PatternRule(#"curl\s[^|;\n]*\|\s*(sudo\s+)?(ba|z)?sh\b"#, 45, "scarica ed esegue codice da internet"),
        PatternRule(#"(curl|wget)\s[^\n]*-o\s*/(tmp|private/tmp|Users/Shared)/"#, 30, "scarica file in una cartella temporanea"),
        PatternRule(#"base64\s+(-d|--decode|-D)"#, 25, "decodifica contenuto offuscato in base64"),
        PatternRule(#"echo\s+['"]?[A-Za-z0-9+/=]{80,}['"]?\s*\|\s*base64"#, 35, "payload base64 incorporato"),
        PatternRule(#"osascript[^\n]*display dialog[^\n]*hidden answer"#, 60, "finta richiesta di password (tipica degli stealer come AMOS)"),
        PatternRule(#"display dialog[^\n]*(password|passwort|mot de passe)"#, 40, "finestra che chiede la password"),
        PatternRule(#"dscl\s+(\.|/Local/Default)\s+-?authonly"#, 55, "verifica la password dell'utente (stealer)"),
        PatternRule(#"security\s+(find-generic-password|find-internet-password|dump-keychain|unlock-keychain)"#, 50, "accede al portachiavi"),
        PatternRule(#"login\.keychain-db|Keychains/"#, 25, "riferimento ai file del portachiavi"),
        PatternRule(#"(Chrome|Chromium|Brave-Browser|Microsoft Edge|Opera|Vivaldi|Arc/User Data)[^\n"']{0,80}/(Login Data|Cookies|Web Data|Local State)\b|Firefox/Profiles[^\n"']{0,80}(cookies\.sqlite|logins\.json|key4\.db)|Cookies\.binarycookies"#, 35, "accede ai dati salvati dei browser (password, cookie)", caseSensitive: true),
        PatternRule(#"Application Support/(Exodus|Electrum|atomic|Coinomi|Guarda|Ledger Live|Binance|TrustWallet)\b|\.electrum/wallets|exodus\.wallet|nkbihfbeogaeaoehlefnkodbefgpgknn|bfnaelmomeimhlpmgjnjophhpkkoljpa"#, 35, "accede ai file di wallet di criptovalute", caseSensitive: true),
        PatternRule(#"Telegram Desktop/tdata|group\.com\.apple\.notes/NoteStore\.sqlite"#, 25, "accede ai dati di Telegram o Note", caseSensitive: true),
        PatternRule(#"ditto\s+-c\s+-k|zip\s+-r[^\n]*/(tmp|Users/Shared)"#, 20, "comprime dati da esfiltrare"),
        PatternRule(#"xattr\s+-[a-z]*[dcr][a-z]*\s[^\n]*com\.apple\.quarantine|xattr\s+-c\b"#, 30, "rimuove l'attributo di quarantena (aggira Gatekeeper)"),
        PatternRule(#"spctl\s+--(master|global)-disable"#, 50, "disattiva Gatekeeper"),
        PatternRule(#"csrutil\s+disable"#, 30, "istruzioni per disattivare SIP"),
        PatternRule(#"/dev/tcp/|bash\s+-i\s+>&|nc\s+(-e|-c)\s|ncat\s[^\n]*-e\s|mkfifo\s[^\n]*nc\s"#, 60, "reverse shell"),
        PatternRule(#"socket[^\n]{0,200}(pty\.spawn|os\.dup2|subprocess\.call\(\[?['"]/bin/(ba|z)?sh)"#, 60, "reverse shell in Python"),
        PatternRule(#"python[23]?\s+-c\s+['"][^'"]*(exec\(|b64decode)"#, 35, "codice Python inline offuscato"),
        PatternRule(#"exec\(\s*(base64\.)?b64decode|eval\(\s*(atob|base64_decode)"#, 45, "esecuzione di codice decodificato"),
        PatternRule(#"launchctl\s+(load|bootstrap)\s"#, 10, "installa un servizio di avvio"),
        PatternRule(#"chmod\s+(\+x|7[0-7]{2})\s+/(tmp|private/tmp|Users/Shared)/"#, 30, "rende eseguibile un file temporaneo"),
        PatternRule(#"killall\s+(Terminal|Dock)|osascript\s+-e\s+['"]tell application "Terminal" to (close|quit)"#, 15, "nasconde le proprie tracce chiudendo il Terminale"),
        PatternRule(#"screencapture\s+-x|AVCaptureDevice|imagesnap"#, 20, "cattura schermo o fotocamera"),
        PatternRule(#"networksetup\s+-(setwebproxy|setsecurewebproxy|setautoproxyurl|setdnsservers)"#, 40, "modifica proxy o DNS"),
        PatternRule(#"security\s+add-trusted-cert"#, 45, "aggiunge un certificato radice attendibile"),
        PatternRule(#"tccutil|TCC\.db"#, 30, "manipola i permessi della privacy (TCC)"),
        PatternRule(#"(pastebin\.com|transfer\.sh|ngrok\.io|api\.telegram\.org/bot|discord(app)?\.com/api/webhooks)"#, 30, "comunica con servizi usati per esfiltrazione o C2"),
        PatternRule(#"\b(\d{1,3}\.){3}\d{1,3}:\d{2,5}/"#, 10, "contatta un indirizzo IP diretto"),
    ]

    static func match(_ text: String) -> [PatternHit] {
        let ns = text as NSString
        var hits: [PatternHit] = []
        for r in textRules {
            if let m = r.regex.firstMatch(in: text, range: NSRange(location: 0, length: ns.length)) {
                let snip = ns.substring(with: m.range).replacingOccurrences(of: "\n", with: " ")
                hits.append(PatternHit(weight: r.weight, description: r.description, snippet: String(snip.prefix(120))))
            }
        }
        return hits
    }

    static func score(_ hits: [PatternHit]) -> Int {
        // Il peso maggiore conta per intero, gli altri a metà: evita che tante regole deboli gonfino il punteggio.
        let w = hits.map(\.weight).sorted(by: >)
        guard let first = w.first else { return 0 }
        return first + w.dropFirst().reduce(0) { $0 + $1 / 2 }
    }

    /// Restituisce l'estratto attorno al primo match più pesante (per l'analisi AI).
    static func excerpt(_ text: String, around hits: [PatternHit], radius: Int = 400) -> String {
        guard let top = hits.max(by: { $0.weight < $1.weight }),
              let r = text.range(of: top.snippet.prefix(40)) else { return String(text.prefix(radius * 2)) }
        let start = text.index(r.lowerBound, offsetBy: -radius, limitedBy: text.startIndex) ?? text.startIndex
        let end = text.index(r.upperBound, offsetBy: radius, limitedBy: text.endIndex) ?? text.endIndex
        return String(text[start..<end])
    }
}

// MARK: - Analisi statica Mach-O

struct MachOReport {
    var isMachO = false
    var archs: [String] = []
    var hasCodeSignature = false
    var entropy: Double = 0
    var packed = false
    var dylibs: [String] = []
    var suspiciousStrings: [String] = []
    var score = 0
    var reasons: [String] = []
}

enum MachO {
    static let magics: Set<UInt32> = [0xfeedface, 0xcefaedfe, 0xfeedfacf, 0xcffaedfe, 0xcafebabe, 0xbebafeca]

    static func isMachO(_ path: String) -> Bool {
        guard let fh = FileHandle(forReadingAtPath: path) else { return false }
        defer { try? fh.close() }
        let d = fh.readData(ofLength: 4)
        guard d.count == 4 else { return false }
        let m = d.withUnsafeBytes { $0.load(as: UInt32.self) }
        return magics.contains(m)
    }

    static let stringIndicators: [(String, Int, String)] = [
        ("hidden answer", 40, "finta richiesta di password"),
        ("dscl . authonly", 40, "verifica password utente"),
        ("authonly", 15, "verifica password utente"),
        ("find-generic-password", 35, "accesso al portachiavi"),
        ("login.keychain-db", 25, "accesso al portachiavi"),
        ("Login Data", 15, "dati dei browser"),
        ("cookies.sqlite", 15, "dati dei browser"),
        ("Exodus", 10, "wallet di criptovalute"),
        ("Electrum", 10, "wallet di criptovalute"),
        ("nkbihfbeogaeaoehlefnkodbefgpgknn", 20, "estensione MetaMask"),
        ("osascript", 10, "esegue AppleScript"),
        ("ditto -c -k", 15, "compressione per esfiltrazione"),
        ("com.apple.quarantine", 15, "manipola la quarantena"),
        ("/dev/tcp/", 30, "reverse shell"),
        ("api.telegram.org/bot", 25, "esfiltrazione via Telegram"),
        ("discord.com/api/webhooks", 25, "esfiltrazione via Discord"),
        ("LaunchAgents", 10, "installa persistenza"),
        ("kSecClassGenericPassword", 15, "accesso al portachiavi"),
    ]

    static func analyze(_ path: String, maxRead: Int = 64 * 1024 * 1024) -> MachOReport {
        var r = MachOReport()
        guard let fh = FileHandle(forReadingAtPath: path) else { return r }
        defer { try? fh.close() }
        let data = fh.readData(ofLength: maxRead)
        guard data.count > 32 else { return r }
        let magic = data.withUnsafeBytes { $0.load(as: UInt32.self) }
        guard magics.contains(magic) else { return r }
        r.isMachO = true

        // Per i binari universali analizza la prima slice.
        var sliceOffset = 0
        if magic == 0xbebafeca || magic == 0xcafebabe {
            let nArch = Int(readBE32(data, 4))
            for i in 0..<min(nArch, 8) {
                let base = 8 + i * 20
                guard base + 20 <= data.count else { break }
                r.archs.append(cpuName(readBE32(data, base)))
                if i == 0 { sliceOffset = Int(readBE32(data, base + 8)) }
            }
        }
        parseLoadCommands(data, sliceOffset, &r)

        r.entropy = entropy(data)
        if data.range(of: Data("UPX!".utf8)) != nil { r.packed = true; r.score += 35; r.reasons.append("compresso con UPX (tecnica di offuscamento)") }
        else if r.entropy > 7.4 { r.packed = true; r.score += 20; r.reasons.append(String(format: "entropia molto alta (%.2f): probabile codice cifrato o compresso", r.entropy)) }

        if !r.hasCodeSignature { r.score += 10; r.reasons.append("nessun comando di firma nel binario") }

        var seen = Set<String>()
        for (s, w, d) in stringIndicators where data.range(of: Data(s.utf8)) != nil {
            r.suspiciousStrings.append(s)
            if !seen.contains(d) { r.score += w; seen.insert(d); r.reasons.append("contiene stringhe legate a: \(d) («\(s)»)") }
        }
        return r
    }

    private static func parseLoadCommands(_ d: Data, _ off: Int, _ r: inout MachOReport) {
        guard off + 32 <= d.count else { return }
        let magic = readLE32(d, off)
        let is64 = magic == 0xfeedfacf
        guard magic == 0xfeedfacf || magic == 0xfeedface else { return }
        if r.archs.isEmpty { r.archs.append(cpuName(readLE32(d, off + 4))) }
        let ncmds = Int(readLE32(d, off + 16))
        var p = off + (is64 ? 32 : 28)
        for _ in 0..<min(ncmds, 512) {
            guard p + 8 <= d.count else { break }
            let cmd = readLE32(d, p), size = Int(readLE32(d, p + 4))
            if cmd == 0x1d { r.hasCodeSignature = true }
            if cmd == 0xc || cmd == 0x80000018 { // LC_LOAD_DYLIB / LC_LOAD_WEAK_DYLIB
                let nameOff = Int(readLE32(d, p + 8))
                if p + nameOff < d.count, size > nameOff {
                    let bytes = d[(p + nameOff)..<min(p + size, d.count)].prefix { $0 != 0 }
                    r.dylibs.append(String(decoding: bytes, as: UTF8.self))
                }
            }
            guard size > 0 else { break }
            p += size
        }
    }

    private static func readLE32(_ d: Data, _ o: Int) -> UInt32 {
        guard o + 4 <= d.count else { return 0 }
        return d[o..<o+4].enumerated().reduce(0) { $0 | UInt32($1.element) << (8 * UInt32($1.offset)) }
    }
    private static func readBE32(_ d: Data, _ o: Int) -> UInt32 {
        guard o + 4 <= d.count else { return 0 }
        return d[o..<o+4].reduce(0) { $0 << 8 | UInt32($1) }
    }
    private static func cpuName(_ t: UInt32) -> String {
        switch t { case 0x0100000c: return "arm64"; case 0x01000007: return "x86_64"; case 7: return "i386"; default: return String(format: "cpu 0x%x", t) }
    }

    static func entropy(_ d: Data) -> Double {
        var counts = [Int](repeating: 0, count: 256)
        d.forEach { counts[Int($0)] += 1 }
        let n = Double(d.count)
        return counts.reduce(0.0) { acc, c in
            guard c > 0 else { return acc }
            let p = Double(c) / n
            return acc - p * log2(p)
        }
    }
}

// MARK: - Hash

func sha256File(_ path: String, maxSize: Int = 300 * 1024 * 1024) -> String? {
    guard let attrs = try? FileManager.default.attributesOfItem(atPath: path),
          let size = attrs[.size] as? Int, size <= maxSize,
          let fh = FileHandle(forReadingAtPath: path) else { return nil }
    defer { try? fh.close() }
    var h = SHA256()
    while true {
        let chunk = fh.readData(ofLength: 1 << 20)
        if chunk.isEmpty { break }
        h.update(data: chunk)
    }
    return h.finalize().map { String(format: "%02x", $0) }.joined()
}

func sha256Hex(_ d: Data) -> String { SHA256.hash(data: d).map { String(format: "%02x", $0) }.joined() }
