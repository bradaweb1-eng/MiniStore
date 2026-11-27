import Foundation
import Security

enum CertificateImportError: LocalizedError, Sendable {
    case invalidIdentity
    case notOnSelectedTeam
    case expiredIdentity
    case fileTooLarge

    var errorDescription: String? {
        switch self {
        case .invalidIdentity: return "Could not open a PKCS#12 signing identity with a matching private key. Check the file and password."
        case .notOnSelectedTeam: return "This signing certificate is not available on the selected Apple developer team."
        case .expiredIdentity: return "This signing certificate is not currently valid."
        case .fileTooLarge: return "The signing identity file is too large. Choose a PKCS#12 (.p12 or .pfx) file."
        }
    }
}

enum CertificateIdentityImport {
    static func verifiedCertificate(in data: Data, password: String) throws -> Data {
        var options = [kSecImportExportPassphrase as String: password] as [String: Any]
        #if os(macOS)
        if #available(macOS 15, *) { options[kSecImportToMemoryOnly as String] = true }
        #endif
        var imported: CFArray?
        guard SecPKCS12Import(data as CFData, options as CFDictionary, &imported) == errSecSuccess,
              let items = imported as? [[String: Any]], items.count == 1,
              let item = items.first?[kSecImportItemIdentity as String],
              CFGetTypeID(item as CFTypeRef) == SecIdentityGetTypeID() else {
            throw CertificateImportError.invalidIdentity
        }
        let identity = item as! SecIdentity
        var certificate: SecCertificate?
        var privateKey: SecKey?
        guard SecIdentityCopyCertificate(identity, &certificate) == errSecSuccess, let certificate,
              SecIdentityCopyPrivateKey(identity, &privateKey) == errSecSuccess, let privateKey,
              let privatePublicKey = SecKeyCopyPublicKey(privateKey),
              let certificatePublicKey = SecCertificateCopyKey(certificate),
              let actual = SecKeyCopyExternalRepresentation(privatePublicKey, nil),
              let expected = SecKeyCopyExternalRepresentation(certificatePublicKey, nil),
              actual == expected else {
            throw CertificateImportError.invalidIdentity
        }
        return SecCertificateCopyData(certificate) as Data
    }

    static func requireMatch(_ certificate: Data, portalCertificate: Data?, validFrom: Date, expiresAt: Date, now: Date = Date()) throws {
        guard certificate == portalCertificate else { throw CertificateImportError.notOnSelectedTeam }
        guard validFrom <= now, now < expiresAt else { throw CertificateImportError.expiredIdentity }
    }

    static func normalizedSerial(_ serial: String) -> String {
        String(serial.uppercased().drop(while: { $0 == "0" }))
    }
}
