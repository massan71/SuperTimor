import Foundation
import Security

/// Controllo di integrità: un'impronta delle app (hash del codice firmato, sviluppatore, versione) e dei file
/// di configurazione importanti. Alla scansione successiva segnala ciò che è cambiato senza un aggiornamento.
enum Integrity {
    struct AppPrint: Codable, Equatable { var id: String; var version: String; var cdhash: String?; var team: String? }
    struct Snapshot: Codable { var date: String; var apps: [String: AppPrint]; var files: [String: String] }

    static var file: URL { Paths.configDir.appendingPathComponent("integrity.json") }

    /// File che il malware modifica per persistenza, accesso remoto o per intercettare l'accesso.
    static var watchedFiles: [String] {
        let h = Paths.home.path
        var f = ["/etc/hosts", "/etc/paths", "/etc/zshrc", "/etc/zprofile", "/etc/profile", "/etc/bashrc",
                 "/etc/ssh/sshd_config", "/etc/ssh/ssh_config", "/etc/pf.conf", "/etc/resolv.conf",
                 "\(h)/.zshrc", "\(h)/.zprofile", "\(h)/.zshenv", "\(h)/.zlogin", "\(h)/.bash_profile", "\(h)/.bashrc",
                 "\(h)/.profile", "\(h)/.ssh/authorized_keys", "\(h)/.ssh/config", "\(h)/.ssh/rc"]
        for dir in ["/etc/pam.d", "/etc/paths.d", "/etc/ssh/sshd_config.d", "/etc/sudoers.d"] {
            f += ((try? FileManager.default.contentsOfDirectory(atPath: dir)) ?? []).map { "\(dir)/\($0)" }
        }
        return f.filter { FileManager.default.isReadableFile(atPath: $0) }
    }

    /// File il cui cambiamento è più grave (accesso remoto, autenticazione).
    static func weight(_ path: String) -> (Int, String) {
        if path.hasSuffix("authorized_keys") || path.hasSuffix(".ssh/rc") { return (50, "chiavi che permettono di entrare nel Mac via SSH") }
        if path.hasPrefix("/etc/pam.d") { return (50, "regole di autenticazione del sistema (PAM)") }
        if path.hasPrefix("/etc/sudoers.d") { return (50, "permessi da amministratore (sudo)") }
        if path.hasPrefix("/etc/ssh") { return (35, "configurazione del server SSH") }
        if path == "/etc/hosts" || path == "/etc/resolv.conf" || path == "/etc/pf.conf" { return (30, "risoluzione dei nomi o firewall") }
        return (20, "file eseguito all'apertura del Terminale")
    }

    static func cdhash(_ path: String) -> (String?, String?) {
        var code: SecStaticCode?
        guard SecStaticCodeCreateWithPath(URL(fileURLWithPath: path) as CFURL, [], &code) == errSecSuccess, let code else { return (nil, nil) }
        var info: CFDictionary?
        SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &info)
        let d = (info as? [String: Any]) ?? [:]
        let hash = (d[kSecCodeInfoUnique as String] as? Data)?.map { String(format: "%02x", $0) }.joined()
        return (hash, d[kSecCodeInfoTeamIdentifier as String] as? String)
    }

    static func current() -> Snapshot {
        var apps: [String: AppPrint] = [:]
        let lock = NSLock()
        let list = Inventory.apps()
        DispatchQueue.concurrentPerform(iterations: list.count) { i in
            let a = list[i]
            let (h, team) = cdhash(a.path)
            let info = (try? Data(contentsOf: URL(fileURLWithPath: a.path).appendingPathComponent("Contents/Info.plist")))
                .flatMap { try? PropertyListSerialization.propertyList(from: $0, format: nil) as? [String: Any] }
            let build = info?["CFBundleVersion"] as? String ?? ""
            lock.lock(); apps[a.path] = AppPrint(id: a.bundleID, version: "\(a.version) (\(build))", cdhash: h, team: team); lock.unlock()
        }
        var files: [String: String] = [:]
        for f in watchedFiles { files[f] = sha256File(f) ?? "" }
        return Snapshot(date: isoNow(), apps: apps, files: files)
    }

    static func run(_ ctx: ScanContext, save: Bool) {
        let now = current()
        ctx.report.bump("impronte_integrità", now.apps.count + now.files.count)
        defer {
            if save, let d = try? JSONEncoder().encode(now) {
                Paths.ensure(Paths.configDir); try? d.write(to: file, options: .atomic)
            }
        }
        guard let prev = (try? Data(contentsOf: file)).flatMap({ try? JSONDecoder().decode(Snapshot.self, from: $0) }) else {
            ctx.report.note("Integrità: prima impronta di app e file importanti salvata; i cambiamenti verranno segnalati dalla prossima scansione")
            return
        }
        let since = "dall'ultima scansione (\(prev.date.prefix(10)))"
        for (path, a) in now.apps {
            guard let p = prev.apps[path], p.id == a.id, let h = a.cdhash, let ph = p.cdhash, h != ph else { continue }
            if let t = a.team, let pt = p.team, t != pt {
                ctx.report.add(.high, "integrità", "App firmata da uno sviluppatore diverso: \((path as NSString).lastPathComponent)", path: path,
                               details: ["sviluppatore \(pt) → \(t) \(since)", "un aggiornamento normale mantiene lo stesso sviluppatore: l'app potrebbe essere stata sostituita"],
                               score: 75, target: path)
            } else if p.version == a.version {
                ctx.report.add(.medium, "integrità", "Codice dell'app cambiato senza aggiornamento: \((path as NSString).lastPathComponent)", path: path,
                               details: ["la versione è sempre \(a.version) ma il codice firmato è diverso \(since)",
                                         "può essere una ri-firma legittima, ma anche un'app sostituita o modificata"],
                               score: 45, target: path)
            }
        }
        for (path, sha) in now.files {
            let (w, what) = weight(path)
            if let old = prev.files[path] {
                guard old != sha else { continue }
                ctx.report.add(Severity.fromScore(w) ?? .low, "integrità", "File importante modificato: \((path as NSString).lastPathComponent)", path: path,
                               details: ["\(what): modificato \(since)", "se non l'hai cambiato tu (o un programma che hai installato), controllalo"],
                               score: w)
            } else if path.contains(".d/") || path.hasSuffix("authorized_keys") {
                ctx.report.add(Severity.fromScore(w) ?? .low, "integrità", "Nuovo file di configurazione: \((path as NSString).lastPathComponent)", path: path,
                               details: ["\(what): comparso \(since)"], score: w)
            }
        }
    }
}
