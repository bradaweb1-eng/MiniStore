import Foundation

@main
struct CertificateRegression {
    enum Failure: Error { case unexpectedAcceptance }

    static func main() throws {
        let p12 = try Data(contentsOf: URL(fileURLWithPath: CommandLine.arguments[1]))
        let publicOnly = try Data(contentsOf: URL(fileURLWithPath: CommandLine.arguments[2]))
        let leaf = try Data(contentsOf: URL(fileURLWithPath: CommandLine.arguments[3]))
        let other = try Data(contentsOf: URL(fileURLWithPath: CommandLine.arguments[4]))
        let password = "fixture-password"
        let verified = try CertificateIdentityImport.verifiedCertificate(in: p12, password: password)
        let now = Date()
        let start = now.addingTimeInterval(-60)
        let end = now.addingTimeInterval(60)
        try CertificateIdentityImport.requireMatch(verified, portalCertificate: leaf, validFrom: start, expiresAt: end, now: now)

        do {
            _ = try CertificateIdentityImport.verifiedCertificate(in: p12, password: "wrong-password")
            throw Failure.unexpectedAcceptance
        } catch CertificateImportError.invalidIdentity { }
        do {
            _ = try CertificateIdentityImport.verifiedCertificate(in: publicOnly, password: password)
            throw Failure.unexpectedAcceptance
        } catch CertificateImportError.invalidIdentity { }
        do {
            try CertificateIdentityImport.requireMatch(verified, portalCertificate: other, validFrom: start, expiresAt: end, now: now)
            throw Failure.unexpectedAcceptance
        } catch CertificateImportError.notOnSelectedTeam { }
        do {
            try CertificateIdentityImport.requireMatch(verified, portalCertificate: leaf, validFrom: start, expiresAt: now, now: now)
            throw Failure.unexpectedAcceptance
        } catch CertificateImportError.expiredIdentity { }
        precondition(CertificateIdentityImport.normalizedSerial("00abcd") == "ABCD")
        print("PKCS#12 import, private-key requirement, certificate match, password, and validity tests passed.")
    }
}
