#if !os(tvOS)
import UIKit
import UniformTypeIdentifiers
import SideSign

@MainActor
final class SigningIdentityImportController: NSObject, UIDocumentPickerDelegate {
    private weak var presenter: UIViewController?
    private var continuation: CheckedContinuation<ALTCertificate?, Error>?

    func run(from presenter: UIViewController) async throws -> ALTCertificate? {
        self.presenter = presenter
        defer { self.presenter = nil }
        return try await withCheckedThrowingContinuation { continuation in
            self.continuation = continuation
            let alert = UIAlertController(
                title: NSLocalizedString("Use Existing Certificate", comment: ""),
                message: NSLocalizedString("Import a password-protected .p12 file containing the certificate and private key already registered to this Apple developer team. You can also finish setup later without changing your certificates.", comment: ""),
                preferredStyle: .alert
            )
            alert.addAction(UIAlertAction(title: NSLocalizedString("Import .p12", comment: ""), style: .default) { [weak alert] _ in
                guard let alert else { return self.finish(.failure(CancellationError())) }
                alert.dismiss(animated: true) { self.chooseFile() }
            })
            alert.addAction(UIAlertAction(title: NSLocalizedString("Do It Later", comment: ""), style: .cancel) { [weak alert] _ in
                guard let alert else { return self.finish(.success(nil)) }
                alert.dismiss(animated: true) { self.finish(.success(nil)) }
            })
            presenter.present(alert, animated: true)
        }
    }

    private func chooseFile() {
        guard let presenter else { return finish(.failure(CancellationError())) }
        let types = ["p12", "pfx"].compactMap { UTType(filenameExtension: $0) }
        let picker = UIDocumentPickerViewController(forOpeningContentTypes: types, asCopy: false)
        picker.delegate = self
        presenter.present(picker, animated: true)
    }

    func documentPicker(_ controller: UIDocumentPickerViewController, didPickDocumentsAt urls: [URL]) {
        guard let url = urls.first else { return finish(.success(nil)) }
        do {
            let scoped = url.startAccessingSecurityScopedResource()
            defer { if scoped { url.stopAccessingSecurityScopedResource() } }
            let file = try FileHandle(forReadingFrom: url)
            defer { try? file.close() }
            let limit = 1_048_576
            let data = try file.read(upToCount: limit + 1) ?? Data()
            guard !data.isEmpty else { throw CertificateImportError.invalidIdentity }
            guard data.count <= limit else { throw CertificateImportError.fileTooLarge }
            controller.dismiss(animated: true) { self.askPassword(for: data) }
        } catch {
            controller.dismiss(animated: true) { self.finish(.failure(error)) }
        }
    }

    func documentPickerWasCancelled(_ controller: UIDocumentPickerViewController) {
        controller.dismiss(animated: true) { self.finish(.success(nil)) }
    }

    private func askPassword(for data: Data) {
        guard let presenter else { return finish(.failure(CancellationError())) }
        let alert = UIAlertController(title: NSLocalizedString("Certificate Password", comment: ""), message: nil, preferredStyle: .alert)
        alert.addTextField { field in
            field.isSecureTextEntry = true
            field.autocorrectionType = .no
            field.autocapitalizationType = .none
        }
        alert.addAction(UIAlertAction(title: NSLocalizedString("Import", comment: ""), style: .default) { [weak alert] _ in
            guard let alert else { return self.finish(.failure(CancellationError())) }
            let password = alert.textFields?.first?.text ?? ""
            let result = Result<ALTCertificate?, Error> {
                guard !password.isEmpty else { throw CertificateImportError.invalidIdentity }
                let verified = try CertificateIdentityImport.verifiedCertificate(in: data, password: password)
                let identity = try CertificateManager.parse(data, password: password)
                guard identity.data.flatMap(getDERData) == verified, !identity.privateKey.isEmpty else {
                    throw CertificateImportError.invalidIdentity
                }
                return identity
            }
            alert.dismiss(animated: true) { self.finish(result) }
        })
        alert.addAction(UIAlertAction(title: NSLocalizedString("Cancel", comment: ""), style: .cancel) { [weak alert] _ in
            guard let alert else { return self.finish(.success(nil)) }
            alert.dismiss(animated: true) { self.finish(.success(nil)) }
        })
        presenter.present(alert, animated: true)
    }

    private func finish(_ result: Result<ALTCertificate?, Error>) {
        let pending = continuation
        continuation = nil
        pending?.resume(with: result)
    }
}
#endif
