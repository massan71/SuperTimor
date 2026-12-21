import Foundation

/// File che l'utente ha ripristinato dalla quarantena: riconosciuti dal contenuto, non dal nome,
/// così un file diverso con lo stesso nome viene comunque controllato.
enum Allowlist {
    static var file: URL { Paths.configDir.appendingPathComponent("allowed.json") }

    static func load() -> [String: String] {
        (try? Data(contentsOf: file)).flatMap { try? JSONDecoder().decode([String: String].self, from: $0) } ?? [:]
    }
    static func save(_ m: [String: String]) {
        Paths.ensure(Paths.configDir)
        let enc = JSONEncoder(); enc.outputFormatting = [.prettyPrinted, .sortedKeys]
        try? enc.encode(m).write(to: file, options: .atomic)
    }

    /// Impronta del contenuto: sha256 del file o, per le cartelle (.app), di tutti i file che contengono.
    static func fingerprint(_ path: String) -> String? {
        let fm = FileManager.default
        var isDir: ObjCBool = false
        guard fm.fileExists(atPath: path, isDirectory: &isDir) else { return nil }
        if !isDir.boolValue { return sha256File(path, maxSize: .max) }
        guard let en = fm.enumerator(atPath: path) else { return nil }
        var lines: [String] = []
        for case let rel as String in en {
            let full = path + "/" + rel
            switch en.fileAttributes?[.type] as? FileAttributeType {
            case .typeRegular?:
                guard let h = sha256File(full, maxSize: .max) else { return nil }
                lines.append("\(rel)\u{0}\(h)")
            case .typeSymbolicLink?:
                lines.append("\(rel)\u{0}→\((try? fm.destinationOfSymbolicLink(atPath: full)) ?? "")")
            default: break
            }
        }
        return "dir:" + sha256Hex(Data(lines.sorted().joined(separator: "\n").utf8))
    }
}

/// Quarantena automatica (facoltativa) dei download ad alto rischio, usata dal monitoraggio in tempo reale.
enum AutoQuarantine {
    static var enabled: Bool { Config.load().auto_quarantine == true }

    /// Percorso vero: la cartella Download può essere un collegamento a un altro disco. Risolve solo la cartella
    /// che contiene il file, così un collegamento viene spostato come tale e non al posto del file a cui punta.
    private static func real(_ path: String) -> String {
        let dir = (path as NSString).deletingLastPathComponent, name = (path as NSString).lastPathComponent
        if ["Downloads", "Desktop"].contains(name), let r = realpath(path, nil) { defer { free(r) }; return String(cString: r) }
        guard let r = realpath(dir, nil) else { return path }
        defer { free(r) }
        return String(cString: r) + "/" + name
    }

    /// Solo rischio ALTO, solo in Download e Scrivania, solo file scaricati: immagini disco, archivi, pacchetti
    /// e app, oppure script e programmi che macOS ha segnato come arrivati da internet.
    static func eligible(_ f: Finding) -> Bool {
        guard f.severity == .high, let t = f.target,
              ["Downloads", "Desktop"].contains(where: { real(t).hasPrefix(real(Paths.home.appendingPathComponent($0).path) + "/") }),
              FileManager.default.fileExists(atPath: t) else { return false }
        switch f.category {
        case "download": return true
        case "file", "yara": return DownloadOrigin.of(t).quarantined
        default: return false
        }
    }
}
