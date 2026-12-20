import Foundation

/// Regole YARA scritte per questo progetto: descrivono il comportamento comune degli stealer per macOS
/// (AMOS/Atomic, Banshee, Poseidon, Cthulhu, MacSync, Odyssey e simili) invece di firme di singoli campioni,
/// così riconoscono anche le varianti nuove. Ogni regola richiede più indizi insieme per limitare i falsi positivi.
enum BuiltinRules {
    static var file: URL { Paths.cacheDir.appendingPathComponent("rules/builtin.yar") }

    static var remoteFile: URL { Paths.cacheDir.appendingPathComponent("rules/remote.yar") }
    static let remoteURL = "https://raw.githubusercontent.com/massan71/SuperTimor/main/rules/supertimor.yar"

    /// Numero di versione scritto nella riga «// version: N» delle regole.
    static func version(of text: String) -> Int {
        guard let r = text.range(of: #"// version: (\d+)"#, options: .regularExpression) else { return 0 }
        return Int(text[r].split(separator: " ").last ?? "") ?? 0
    }
    static var builtinVersion: Int { version(of: source) }

    /// Le regole da usare: quelle scaricate da GitHub se più recenti di quelle incluse nel programma.
    static func install() -> String {
        if let remote = try? String(contentsOf: remoteFile, encoding: .utf8), version(of: remote) > builtinVersion {
            return remoteFile.path
        }
        let data = Data(source.utf8)
        if (try? Data(contentsOf: file)) != data {
            Paths.ensure(file.deletingLastPathComponent())
            try? data.write(to: file, options: .atomic)
        }
        return file.path
    }

    /// `supertimor update`: scarica la versione più recente delle regole dal repository e la usa solo
    /// se compila senza errori con yarac.
    static func update() -> Result<Int, Updater.UpdateError> {
        let r = http(remoteURL, timeout: 30)
        guard r.status == 200, let text = String(data: r.data, encoding: .utf8) else {
            return .failure(.init(message: "GitHub HTTP \(r.status)"))
        }
        let v = version(of: text)
        let count = text.components(separatedBy: "\nrule ").count - 1
        guard v > builtinVersion else {
            try? FileManager.default.removeItem(at: remoteFile)
            return .success(source.components(separatedBy: "\nrule ").count - 1)
        }
        let yarac = sh(["which", "yarac"]).out.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !yarac.isEmpty else { return .failure(.init(message: "serve yara per verificare le regole (brew install yara)")) }
        let tmp = FileManager.default.temporaryDirectory.appendingPathComponent("supertimor-rules-\(UUID().uuidString).yar")
        defer { try? FileManager.default.removeItem(at: tmp); try? FileManager.default.removeItem(atPath: tmp.path + "c") }
        try? r.data.write(to: tmp)
        let c = sh([yarac, tmp.path, tmp.path + "c"], timeout: 60)
        guard c.code == 0 else { return .failure(.init(message: "regole scaricate non valide: \(c.err.prefix(160))")) }
        Paths.ensure(remoteFile.deletingLastPathComponent())
        try? r.data.write(to: remoteFile, options: .atomic)
        return .success(count)
    }

    /// Spiegazione in italiano di ogni regola, mostrata nei risultati.
    static let descriptions: [String: String] = [
        "Stealer_AppleScript_PasswordPhish": "finta finestra che chiede la password del Mac e la verifica con dscl (tecnica di AMOS, Banshee, Cthulhu, Poseidon)",
        "Stealer_DataGrabber": "raccoglie dati di browser, portachiavi e wallet di criptovalute e li comprime per inviarli",
        "Stealer_AppleScript_Exfil": "AppleScript che copia dati personali, li comprime e li invia con curl",
        "Stealer_Telegram_Exfil": "invia file o dati rubati a un bot Telegram",
        "Stealer_Discord_Exfil": "invia dati rubati a un webhook Discord",
        "Stealer_Keychain_Exfil": "legge il portachiavi di login e lo invia in rete",
        "Stealer_MachO_Indicators": "programma compilato con i segnali tipici di uno stealer (browser, wallet, portachiavi, AppleScript)",
        "Loader_Quarantine_Bypass": "scarica ed esegue un programma dopo aver tolto la quarantena di Gatekeeper",
        "Loader_Encoded_Osascript": "esegue AppleScript nascosto in base64",
        "Loader_Curl_Pipe_Shell": "scarica codice da internet e lo esegue subito (curl | bash) con offuscamento",
        "Lure_Terminal_Paste": "istruzioni per incollare un comando nel Terminale (truffa «ClickFix»)",
        "Backdoor_Reverse_Shell": "apre una shell remota verso un altro computer",
        "Persistence_Hidden_LaunchAgent": "si installa come LaunchAgent puntando a un file nascosto",
    ]

    static func describe(_ rule: String) -> String? { descriptions[rule] }

    /// Le regole scaricate possono portare la spiegazione in italiano nel campo meta «description_it».
    static func remoteDescriptions() -> [String: String] {
        guard let text = try? String(contentsOf: remoteFile, encoding: .utf8) else { return [:] }
        var out: [String: String] = [:]
        var rule: String?
        for line in text.split(separator: "\n") {
            let t = line.trimmingCharacters(in: .whitespaces)
            if t.hasPrefix("rule ") { rule = t.dropFirst(5).split(separator: " ").first.map(String.init) }
            else if t.hasPrefix("description_it"), let rule, let q1 = t.firstIndex(of: "\""), let q2 = t.lastIndex(of: "\""), q1 < q2 {
                out[rule] = String(t[t.index(after: q1)..<q2])
            }
        }
        return out
    }

    static let source = #"""
// Regole YARA di SuperTimor per gli stealer per macOS. Licenza MIT.
// version: 2026122101
// Ogni regola può avere description_it: la spiegazione mostrata nei risultati.

rule Stealer_AppleScript_PasswordPhish
{
    meta:
        description = "AppleScript password prompt verified with dscl (AMOS, Banshee, Cthulhu, Poseidon)"
    strings:
        $dlg = "display dialog" nocase
        $hidden = "hidden answer" nocase
        $def = "default answer" nocase
        $v1 = "dscl . authonly" nocase
        $v2 = "dscl /Local/Default -authonly" nocase
        $v3 = "-authonly" nocase
    condition:
        filesize < 30MB and $dlg and $hidden and $def and any of ($v*)
}

rule Stealer_DataGrabber
{
    meta:
        description = "Collects browser, keychain and crypto wallet data and archives it"
    strings:
        $b1 = "Google/Chrome/" nocase
        $b2 = "BraveSoftware/Brave-Browser" nocase
        $b3 = "Microsoft Edge/" nocase
        $b4 = "Firefox/Profiles" nocase
        $b5 = "Yandex/YandexBrowser" nocase
        $b6 = "com.operasoftware.Opera" nocase
        $b7 = "Vivaldi/" nocase
        $b8 = "Arc/User Data" nocase
        $k1 = "login.keychain-db"
        $k2 = "Cookies.binarycookies"
        $w1 = "Exodus/exodus.wallet" nocase
        $w2 = "Electrum/wallets" nocase
        $w3 = "atomic/Local Storage/leveldb" nocase
        $w4 = "Coinomi/wallets" nocase
        $w5 = "Guarda/Local Storage" nocase
        $w6 = "Ledger Live" nocase
        $w7 = "Binance/app-store.json" nocase
        $w8 = "Wasabi/client/Wallets" nocase
        $w9 = "@trezor/suite-desktop" nocase
        $w10 = "nkbihfbeogaeaoehlefnkodbefgpgknn"
        $w11 = "bfnaelmomeimhlpmgjnjophhpkkoljpa"
        $w12 = "egjidjbpglichdcondbcbdnbeeppgdph"
        $z1 = "ditto -c -k" nocase
        $z2 = "zip -r" nocase
        $z3 = "/tmp/" nocase
    condition:
        filesize < 50MB and 3 of ($b*) and any of ($k*) and 3 of ($w*) and ($z1 or $z2) and $z3
}

rule Stealer_AppleScript_Exfil
{
    meta:
        description = "AppleScript that gathers personal data, archives it and uploads it with curl"
    strings:
        $as1 = "do shell script" nocase
        $as2 = "POSIX path" nocase
        $as3 = "path to home folder" nocase
        $d1 = "Application Support/Google/Chrome" nocase
        $d2 = "Application Support/Firefox" nocase
        $d3 = "Keychains/login.keychain-db" nocase
        $d4 = "Notes/NoteStore.sqlite" nocase
        $d5 = "Safari/Cookies" nocase
        $d6 = "exodus" nocase
        $d7 = "Electrum" nocase
        $z = "ditto -c -k" nocase
        $c1 = "curl" nocase
        $c2 = "-F " nocase
        $c3 = "POST" nocase
    condition:
        filesize < 10MB and $as1 and any of ($as2, $as3) and 2 of ($d*) and $z and $c1 and any of ($c2, $c3)
}

rule Stealer_Telegram_Exfil
{
    meta:
        description = "Sends files or data to a Telegram bot"
    strings:
        $t = "api.telegram.org/bot" nocase
        $m1 = "sendDocument" nocase
        $m2 = "sendMessage" nocase
        $d1 = "login.keychain-db"
        $d2 = "Login Data"
        $d3 = "Cookies"
        $d4 = "wallet" nocase
        $d5 = "dscl" nocase
        $d6 = "system_profiler" nocase
        $d7 = "ditto -c -k" nocase
    condition:
        filesize < 30MB and $t and any of ($m*) and 2 of ($d*)
}

rule Stealer_Discord_Exfil
{
    meta:
        description = "Sends stolen data to a Discord webhook"
    strings:
        $w1 = "discord.com/api/webhooks/" nocase
        $w2 = "discordapp.com/api/webhooks/" nocase
        $d1 = "login.keychain-db"
        $d2 = "Login Data"
        $d3 = "Local Storage/leveldb" nocase
        $d4 = "wallet" nocase
        $d5 = "ditto -c -k" nocase
    condition:
        filesize < 30MB and any of ($w*) and 2 of ($d*)
}

rule Stealer_Keychain_Exfil
{
    meta:
        description = "Reads the login keychain and sends it over the network"
    strings:
        $k1 = "login.keychain-db"
        $k2 = "security dump-keychain" nocase
        $k3 = "find-generic-password" nocase
        $k4 = "chainbreaker" nocase
        $n1 = "curl" nocase
        $n2 = "NSURLSession"
        $n3 = "http://" nocase
        $n4 = "https://" nocase
        $p = "dscl" nocase
    condition:
        filesize < 30MB and $k1 and any of ($k2, $k3, $k4) and any of ($n*) and $p
}

rule Stealer_MachO_Indicators
{
    meta:
        description = "Compiled binary with the typical strings of a macOS stealer"
    strings:
        $b1 = "Google/Chrome" nocase
        $b2 = "BraveSoftware" nocase
        $b3 = "Firefox/Profiles" nocase
        $b4 = "Microsoft Edge" nocase
        $w1 = "Exodus" nocase
        $w2 = "Electrum" nocase
        $w3 = "Coinomi" nocase
        $w4 = "atomic/Local Storage" nocase
        $w5 = "nkbihfbeogaeaoehlefnkodbefgpgknn"
        $w6 = "Ledger Live" nocase
        $k = "login.keychain-db"
        $o1 = "osascript" nocase
        $o2 = "hidden answer" nocase
        $o3 = "authonly" nocase
    condition:
        (uint32(0) == 0xfeedfacf or uint32(0) == 0xcffaedfe or uint32(0) == 0xbebafeca or uint32(0) == 0xcafebabe)
        and filesize < 60MB and 2 of ($b*) and 2 of ($w*) and $k and 2 of ($o*)
}

rule Loader_Quarantine_Bypass
{
    meta:
        description = "Removes the Gatekeeper quarantine and downloads and runs a payload"
    strings:
        $q1 = "xattr -c" nocase
        $q2 = "xattr -d com.apple.quarantine" nocase
        $q3 = "xattr -rd com.apple.quarantine" nocase
        $q4 = "xattr -cr" nocase
        $c1 = "curl -" nocase
        $c2 = "curl " nocase
        $x1 = "chmod +x" nocase
        $x2 = "chmod 777" nocase
        $x3 = "chmod 755" nocase
        $t1 = "/tmp/" nocase
        $t2 = "$TMPDIR" nocase
        $o1 = "base64 -d" nocase
        $o2 = "base64 --decode" nocase
        $o3 = "| bash" nocase
        $o4 = "| sh" nocase
        $o5 = "nohup" nocase
        $o6 = "&>/dev/null &" nocase
    condition:
        filesize < 5MB and any of ($q*) and any of ($c*) and any of ($x*) and any of ($t*) and 2 of ($o*)
}

rule Loader_Encoded_Osascript
{
    meta:
        description = "Runs AppleScript hidden in base64"
    strings:
        $a1 = "| osascript" nocase
        $a2 = "|osascript" nocase
        $a3 = "osascript -e \"$(" nocase
        $b1 = "base64 -d" nocase
        $b2 = "base64 --decode" nocase
        $b3 = "base64 -D" nocase
    condition:
        filesize < 5MB and any of ($a*) and any of ($b*)
}

rule Loader_Curl_Pipe_Shell
{
    meta:
        description = "Downloads code and runs it immediately, with obfuscation"
    strings:
        $p1 = /curl[^\n|]{0,200}\|\s*(ba|z)?sh/ nocase
        $p2 = /eval\s*"?\$\(\s*(echo|printf)[^\n]{0,200}base64/ nocase
        $o1 = "base64" nocase
        $o2 = "xxd -r" nocase
        $o3 = "rev |" nocase
        $o4 = "/dev/null 2>&1 &" nocase
        $h = "Homebrew/install" nocase
    condition:
        filesize < 2MB and ($p1 or $p2) and 2 of ($o*) and not $h
}

rule Lure_Terminal_Paste
{
    meta:
        description = "Text or page telling the user to paste a command into Terminal (ClickFix scam)"
    strings:
        $t = "Terminal"
        $i1 = "Cmd + V" nocase
        $i2 = "Command + V" nocase
        $i3 = "Cmd+V" nocase
        $i4 = "\xe2\x8c\x98V"
        $v1 = "verify you are human" nocase
        $v2 = "not a robot" nocase
        $v3 = "human verification" nocase
        $v4 = "verifica di essere umano" nocase
        $c1 = "curl " nocase
        $c2 = "osascript" nocase
        $c3 = "base64" nocase
    condition:
        filesize < 1MB and not (uint32(0) == 0xfeedfacf or uint32(0) == 0xcffaedfe or uint32(0) == 0xbebafeca or uint32(0) == 0xcafebabe)
        and $t and any of ($i*) and any of ($v*) and any of ($c*)
}

rule Backdoor_Reverse_Shell
{
    meta:
        description = "Opens a remote shell to another computer"
    strings:
        $s1 = /bash -i\s*>&\s*\/dev\/tcp\// nocase
        $s2 = /\/dev\/tcp\/[0-9a-z.\-]+\/[0-9]{2,5}/ nocase
        $s3 = /mkfifo [^\n]{0,80}nc [^\n]{0,80}\/bin\/(ba|z)?sh/ nocase
        $s4 = /socket\.socket\([^\n]{0,200}(dup2|pty\.spawn)/ nocase
    condition:
        filesize < 5MB and any of them
}

rule Persistence_Hidden_LaunchAgent
{
    meta:
        description = "Installs a LaunchAgent that runs a hidden file"
    strings:
        $l1 = "Library/LaunchAgents/" nocase
        $l2 = "launchctl load" nocase
        $l3 = "launchctl bootstrap" nocase
        $r = "RunAtLoad"
        $h = /<string>[^<]{0,200}\/\.[a-zA-Z0-9_\-]{2,40}(\/[^<]{0,100})?<\/string>/
        $c1 = "curl" nocase
        $c2 = "osascript" nocase
    condition:
        filesize < 5MB and $l1 and any of ($l2, $l3) and $r and $h and any of ($c*)
}
"""#
}
