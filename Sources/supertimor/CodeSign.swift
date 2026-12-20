import Foundation
import Security

/// Informazioni sulla firma del codice, ottenute con Security.framework (nessun processo esterno).
struct SignInfo: Codable {
    var signed = false
    var adhoc = false
    var apple = false
    var notarized: Bool?
    var valid: Bool?
    var authority: String?
    var team: String?
    var identifier: String?
    var error: String?

    var summary: String {
        if !signed { return "NON firmato" }
        if valid == false { return "firma NON valida" + (error.map { " (\($0))" } ?? "") }
        if adhoc { return "firma ad-hoc (nessuno sviluppatore identificato)" }
        if apple { return "firmato da Apple" }
        var s = "firmato: \(authority ?? "sconosciuto")"
        if notarized == false { s += ", NON notarizzato" }
        return s
    }

    /// Punteggio euristico associato alla firma.
    var riskScore: Int {
        if !signed { return 30 }
        if valid == false { return 50 }
        if adhoc { return 20 }
        if !apple && notarized == false { return 10 }
        return 0
    }

    var severity: Severity? {
        if !signed || adhoc { return .medium }
        if valid == false { return .high }
        return nil
    }
}

enum CodeSign {
    private static var cache: [String: SignInfo] = [:]
    private static let lock = NSLock()

    static func info(_ path: String, verify: Bool = true, deep: Bool = false) -> SignInfo {
        let key = "\(path)|\(verify)|\(deep)"
        lock.lock()
        if let c = cache[key] { lock.unlock(); return c }
        lock.unlock()

        var info = SignInfo()
        var codeRef: SecStaticCode?
        let url = URL(fileURLWithPath: path) as CFURL
        var status = SecStaticCodeCreateWithPath(url, [], &codeRef)
        guard status == errSecSuccess, let code = codeRef else {
            info.error = "impossibile leggere (\(status))"
            return store(key, info)
        }

        var dictRef: CFDictionary?
        status = SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &dictRef)
        let dict = (dictRef as? [String: Any]) ?? [:]
        if status == errSecCSUnsigned || dict[kSecCodeInfoIdentifier as String] == nil {
            info.signed = false
            return store(key, info)
        }
        info.signed = true
        info.identifier = dict[kSecCodeInfoIdentifier as String] as? String
        info.team = dict[kSecCodeInfoTeamIdentifier as String] as? String
        if let flags = dict[kSecCodeInfoFlags as String] as? UInt32, flags & 0x0002 != 0 {
            info.adhoc = true
        }
        if let certs = dict[kSecCodeInfoCertificates as String] as? [SecCertificate], let leaf = certs.first {
            info.authority = SecCertificateCopySubjectSummary(leaf) as String?
        } else {
            info.adhoc = true
        }

        if satisfies(code, "anchor apple") { info.apple = true }
        if let a = info.authority, a == "Software Signing" || a == "Apple Mac OS Application Signing" {
            info.apple = true
        }

        if verify {
            var flags: UInt32 = kSecCSStrictValidate
            if deep { flags |= kSecCSCheckNestedCode | kSecCSCheckAllArchitectures }
            var err: Unmanaged<CFError>?
            let st = SecStaticCodeCheckValidityWithErrors(code, SecCSFlags(rawValue: flags), nil, &err)
            info.valid = st == errSecSuccess
            if st != errSecSuccess {
                info.error = (err?.takeRetainedValue()).map { CFErrorCopyDescription($0) as String } ?? "errore \(st)"
            }
            if !info.apple && !info.adhoc {
                info.notarized = satisfies(code, "notarized")
            }
        }
        return store(key, info)
    }

    private static func satisfies(_ code: SecStaticCode, _ req: String) -> Bool {
        var r: SecRequirement?
        guard SecRequirementCreateWithString(req as CFString, [], &r) == errSecSuccess, let req = r else { return false }
        return SecStaticCodeCheckValidity(code, [], req) == errSecSuccess
    }

    private static func store(_ key: String, _ i: SignInfo) -> SignInfo {
        lock.lock(); cache[key] = i; lock.unlock()
        return i
    }
}
