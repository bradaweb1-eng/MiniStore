//
//  SignInFlowHandler.swift
//  SideStore
//
//  Created by Magesh K on 8/9/26.
//  Copyright © 2026 SideStore. All rights reserved.
//

import UIKit
import SideSign

class SignInFlowHandler: AnyObject, SignInHandler, AnisetteServerHandler {
    
    private weak var presentingViewController: UIViewController?
    private weak var presentedAuthVC: AuthenticationViewController?
    private let onCancel: () -> Void
    @MainActor private var verificationPrompt: VerificationPrompt?
    @MainActor private var credentialsCancelled = false
    
    private var credentialsContinuation: CheckedContinuation<(String, String), Error>?
    private var activeAuthCompletionHandler: ((Result<(ALTAccount, ALTAppleAPISession), Error>) -> Void)?
    var showsDoItLater: Bool = false
    
    private lazy var navigationController: UINavigationController = {
        let storyboard = UIStoryboard(name: "Authentication", bundle: nil)
        let navigationController = storyboard.instantiateViewController(withIdentifier: "navigationController") as! UINavigationController
        navigationController.isModalInPresentation = true
        return navigationController
    }()
    
    init(presentingViewController: UIViewController?, onCancel: @escaping () -> Void = {}) {
        self.presentingViewController = presentingViewController
        self.onCancel = onCancel
    }

    private var isPresenterAvailable: Bool {
        return self.presentingViewController != nil || self.navigationController.presentingViewController != nil
    }

    private var activePresenter: UIViewController? {
        if self.navigationController.presentingViewController != nil {
            return self.navigationController
        }
        return self.presentingViewController?.presentedViewController ?? self.presentingViewController
    }
    
    @MainActor
    func credentials() async throws -> (String, String) {
        guard !credentialsCancelled else { throw CancellationError() }
        try Task.checkCancellation()
        guard let presentingViewController = self.presentingViewController else {
            throw OperationError.invalidParameters("SignInFlowHandler: Cannot prompt for credentials because presentingViewController is nil")
        }
        
        if let _ = self.presentedAuthVC {
            return try await withCheckedThrowingContinuation { continuation in
                self.credentialsContinuation = continuation
            }
        }
        
        return try await withCheckedThrowingContinuation { continuation in
            self.credentialsContinuation = continuation
            
            let storyboard = UIStoryboard(name: "Authentication", bundle: nil)
            let authVC = storyboard.instantiateViewController(withIdentifier: "authenticationViewController") as! AuthenticationViewController
            self.presentedAuthVC = authVC
            
            authVC.authenticationHandler = { [weak self] (appleID, password, completionHandler) in
                guard let self, let credsContinuation = self.credentialsContinuation else { return }
                self.credentialsContinuation = nil
                self.activeAuthCompletionHandler = completionHandler
                credsContinuation.resume(returning: (appleID, password))
            }
            
            authVC.completionHandler = { [weak self] (result) in
                guard let self = self else { return }
                if result == nil {
                    self.credentialsCancelled = true
                    self.onCancel()
                    self.verificationPrompt?.cancel()
                    self.activeAuthCompletionHandler = nil
                    if let credsContinuation = self.credentialsContinuation {
                        self.credentialsContinuation = nil
                        credsContinuation.resume(throwing: OperationError.cancelled)
                    }
                    self.presentedAuthVC = nil
                    
                    if self.navigationController.presentingViewController != nil {
                        self.navigationController.dismiss(animated: true)
                    }
                } else {
                    // Success (dismissed)
                    self.presentedAuthVC = nil
                }
            }
            
            self.navigationController.view.tintColor = .altInvertedPrimary
            self.navigationController.setViewControllers([authVC], animated: false)
            presentingViewController.present(self.navigationController, animated: true)
        }
    }
    
    @MainActor
    func handleSignInResult(_ result: Result<(ALTAccount, ALTAppleAPISession), Error>) async {
        if let completionHandler = self.activeAuthCompletionHandler {
            self.activeAuthCompletionHandler = nil
            switch result {
            case .success((let account, let session)):
                completionHandler(.success((account, session)))
            case .failure(let error):
                completionHandler(.failure(error))
            }
        }
    }
    
    @MainActor
    func verificationCode(for request: TwoFactorRequest) async throws -> TwoFactorResponse {
        guard !credentialsCancelled else { throw CancellationError() }
        guard verificationPrompt == nil else { throw AuthenticationFailure.verificationPromptInProgress }
        defer { verificationPrompt = nil }

        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                let prompt = VerificationPrompt(continuation)
                verificationPrompt = prompt
                guard !Task.isCancelled else {
                    prompt.cancel()
                    return
                }
                let message = request.error == nil ? nil : NSLocalizedString("Apple did not accept the verification code. Try again.", comment: "")
                switch request {
                case .selectDeliveryMethod(let preferredMode, let phoneNumbers):
                    showDeliveryMethodDialog(preferredMode: preferredMode, phoneNumbers: phoneNumbers, activeID: phoneNumbers.first?.id ?? "", prompt: prompt)
                case .trustedDevice:
                    promptCodeEntry(title: NSLocalizedString("Please enter the 6-digit verification code that was sent to your Apple devices.", comment: ""), message: message, phoneNumbers: [], activePhoneID: "", mode: .trustedDevice, prompt: prompt)
                case .sms(let phoneNumbers, let activeID, _):
                    let title = phoneNumbers.first(where: { $0.id == activeID && !$0.number.isEmpty }).map {
                        String(format: NSLocalizedString("Please enter the 6-digit verification code sent via SMS to %@.", comment: ""), $0.number)
                    } ?? NSLocalizedString("Enter the 6-digit verification code sent via SMS.", comment: "")
                    promptCodeEntry(title: title, message: message, phoneNumbers: phoneNumbers, activePhoneID: activeID, mode: .sms, prompt: prompt)
                case .voice(let phoneNumbers, let activeID, _):
                    let title = phoneNumbers.first(where: { $0.id == activeID && !$0.number.isEmpty }).map {
                        String(format: NSLocalizedString("Please enter the 6-digit verification code sent via phone call to %@.", comment: ""), $0.number)
                    } ?? NSLocalizedString("Enter the 6-digit verification code sent via phone call.", comment: "")
                    promptCodeEntry(title: title, message: message, phoneNumbers: phoneNumbers, activePhoneID: activeID, mode: .voice, prompt: prompt)
                }
            }
        } onCancel: {
            Task { @MainActor [weak self] in self?.verificationPrompt?.cancel() }
        }
    }

    @MainActor
    private final class VerificationPrompt {
        private var continuation: CheckedContinuation<TwoFactorResponse, Error>?
        weak var alert: UIAlertController?
        var isPending: Bool { continuation != nil }

        init(_ continuation: CheckedContinuation<TwoFactorResponse, Error>) {
            self.continuation = continuation
        }

        func resume(returning response: TwoFactorResponse) {
            finish(.success(response))
        }

        func finish(_ result: Result<TwoFactorResponse, Error>) {
            let pending = continuation
            continuation = nil
            pending?.resume(with: result)
        }

        func cancel() {
            alert?.dismiss(animated: false)
            finish(.failure(CancellationError()))
        }
    }

    @MainActor
    private func presentVerificationAlert(_ alert: UIAlertController, prompt: VerificationPrompt) {
        prompt.alert = alert
        Task { @MainActor in
            let deadline = ProcessInfo.processInfo.systemUptime + 120
            do {
                while prompt.isPending && ProcessInfo.processInfo.systemUptime < deadline {
                    guard let presenter = self.activePresenter else { throw CancellationError() }
                    // System 2FA UI and dismissal of the previous MiniStore alert are both transient.
                    if let window = presenter.viewIfLoaded?.window,
                       window.windowScene?.activationState == .foregroundActive,
                       !presenter.isBeingDismissed, presenter.transitionCoordinator == nil,
                       presenter.presentedViewController == nil, !(presenter is UIAlertController) {
                        presenter.present(alert, animated: true)
                        return
                    }
                    try await Task.sleep(nanoseconds: 100_000_000)
                }
                if prompt.isPending { throw AuthenticationFailure.verificationPresentationTimedOut }
            } catch {
                prompt.finish(.failure(error))
            }
        }
    }

    @MainActor
    func accountRepair(url: URL, message: String) async -> AccountRepairDecision {
        guard self.isPresenterAvailable else {
            return .cancel
        }

        return await withCheckedContinuation { continuation in
            let appleAccountURL = AppConstants.URLs.appleAccount
            let baseMessage = message.isEmpty ? AppConstants.defaultAccountRepairMessage : message
            let displayMessage = """
                \(baseMessage)

                \(NSLocalizedString("Warning: Repeatedly skipping this without completing required verification or terms may lead to your account being restricted by Apple over time.", comment: ""))
                """

            let alert = UIAlertController(
                title: NSLocalizedString("Account Repair Required", comment: ""),
                message: displayMessage,
                preferredStyle: .alert
            )

            alert.addAction(UIAlertAction(title: NSLocalizedString("Open Developer Account", comment: ""), style: .default) { [weak self] _ in
                self?.activePresenter?.openWebURL(url)
                continuation.resume(returning: .cancel)
            })

            alert.addAction(UIAlertAction(title: NSLocalizedString("Open Apple Account", comment: ""), style: .default) { [weak self] _ in
                self?.activePresenter?.openWebURL(appleAccountURL)
                continuation.resume(returning: .cancel)
            })

            alert.addAction(UIAlertAction(title: NSLocalizedString("Skip & Continue", comment: ""), style: .default) { _ in
                continuation.resume(returning: .proceed)
            })

            alert.addAction(UIAlertAction(title: systemLocalizedString("Cancel"), style: .cancel) { _ in
                continuation.resume(returning: .cancel)
            })

            self.present(alert)
        }
    }

    @MainActor
    private func promptCodeEntry(title: String, message: String?, phoneNumbers: [TrustedPhoneNumber], activePhoneID: String,
                                 mode: TwoFactorDeliveryMode, prompt: VerificationPrompt) {
        let alert = UIAlertController(title: title, message: message, preferredStyle: .alert)
        let submit = UIAlertAction(title: NSLocalizedString("Continue", comment: ""), style: .default) { [weak alert] _ in
            guard let code = alert?.textFields?.first?.text, Self.isVerificationCode(code) else { return }
            prompt.resume(returning: .verificationCode(code))
        }
        submit.isEnabled = false
        alert.addAction(submit)
        alert.addTextField { textField in
            textField.textContentType = .oneTimeCode
            textField.autocorrectionType = .no
            textField.keyboardType = .numberPad
            textField.addAction(UIAction { [weak textField, weak submit] _ in
                submit?.isEnabled = Self.isVerificationCode(textField?.text ?? "")
            }, for: .editingChanged)
        }

        if mode != .trustedDevice {
            let resend = mode == .sms ? NSLocalizedString("Resend SMS", comment: "") : NSLocalizedString("Call Again", comment: "")
            alert.addAction(UIAlertAction(title: resend, style: .default) { _ in
                prompt.resume(returning: mode == .sms ? .requestSMS(phoneID: activePhoneID) : .requestVoice(phoneID: activePhoneID))
            })
            if phoneNumbers.count > 1 {
                alert.addAction(UIAlertAction(title: NSLocalizedString("Choose Different Number", comment: ""), style: .default) { _ in
                    self.showPhoneNumberSelectionDialog(phoneNumbers: phoneNumbers, activeID: activePhoneID, mode: mode, prompt: prompt)
                })
            }
        }
        alert.addAction(UIAlertAction(title: NSLocalizedString("Other Options…", comment: ""), style: .default) { _ in
            self.showDeliveryMethodDialog(preferredMode: mode == .trustedDevice ? .sms : .trustedDevice, phoneNumbers: phoneNumbers, activeID: activePhoneID, prompt: prompt)
        })
        alert.addAction(UIAlertAction(title: systemLocalizedString("Cancel"), style: .cancel) { _ in
            prompt.resume(returning: .cancel)
        })
        presentVerificationAlert(alert, prompt: prompt)
    }

    private static func isVerificationCode(_ code: String) -> Bool {
        code.utf8.count == 6 && code.utf8.allSatisfy { (48...57).contains($0) }
    }

    @MainActor
    private func showDeliveryMethodDialog(preferredMode: TwoFactorDeliveryMode,
                                          phoneNumbers: [TrustedPhoneNumber],
                                          activeID: String,
                                          prompt: VerificationPrompt)
    {
        let alert = UIAlertController(
            title: NSLocalizedString("Verification Method", comment: ""),
            message: NSLocalizedString("How would you like to receive your verification code?", comment: ""),
            preferredStyle: .alert
        )

        let isAppleDefault = (preferredMode == .trustedDevice)
        let trustedDeviceTitle = isAppleDefault
            ? NSLocalizedString("Apple Devices (Recommended)", comment: "")
            : NSLocalizedString("Apple Devices", comment: "")
        let trustedDeviceAction = UIAlertAction(title: trustedDeviceTitle, style: .default) { _ in
            prompt.resume(returning: .requestTrustedDevice)
        }
        alert.addAction(trustedDeviceAction)

        let isSMSDefault = (preferredMode == .sms)
        let smsTitle = isSMSDefault
            ? NSLocalizedString("Text Message (SMS) (Recommended)", comment: "")
            : NSLocalizedString("Text Message (SMS)", comment: "")
        let smsAction = UIAlertAction(title: smsTitle, style: .default) { [weak self] _ in
            guard let self = self else {
                prompt.resume(returning: .cancel)
                return
            }
            if phoneNumbers.count > 1 {
                self.showPhoneNumberSelectionDialog(phoneNumbers: phoneNumbers, activeID: activeID, mode: .sms, prompt: prompt)
            } else {
                let targetID = phoneNumbers.first?.id ?? activeID
                prompt.resume(returning: .requestSMS(phoneID: targetID))
            }
        }
        alert.addAction(smsAction)

        let isVoiceDefault = (preferredMode == .voice)
        let voiceTitle = isVoiceDefault
            ? NSLocalizedString("Phone Call (Recommended)", comment: "")
            : NSLocalizedString("Phone Call", comment: "")
        let voiceAction = UIAlertAction(title: voiceTitle, style: .default) { [weak self] _ in
            guard let self = self else {
                prompt.resume(returning: .cancel)
                return
            }
            if phoneNumbers.count > 1 {
                self.showPhoneNumberSelectionDialog(phoneNumbers: phoneNumbers, activeID: activeID, mode: .voice, prompt: prompt)
            } else {
                let targetID = phoneNumbers.first?.id ?? activeID
                prompt.resume(returning: .requestVoice(phoneID: targetID))
            }
        }
        alert.addAction(voiceAction)

        alert.addAction(UIAlertAction(title: systemLocalizedString("Cancel"), style: .cancel) { _ in
            prompt.resume(returning: .cancel)
        })

        switch preferredMode {
        case .trustedDevice:
            alert.preferredAction = trustedDeviceAction
        case .sms:
            alert.preferredAction = smsAction
        case .voice:
            alert.preferredAction = voiceAction
        }

        self.presentVerificationAlert(alert, prompt: prompt)
    }

    @MainActor
    private func showPhoneNumberSelectionDialog(phoneNumbers: [TrustedPhoneNumber],
                                                 activeID: String,
                                                 mode: TwoFactorDeliveryMode,
                                                 prompt: VerificationPrompt)
    {
        let alert = UIAlertController(
            title: NSLocalizedString("Select Phone Number", comment: ""),
            message: NSLocalizedString("Choose a phone number to receive your verification code:", comment: ""),
            preferredStyle: .alert
        )

        for phone in phoneNumbers {
            let isCurrent = (phone.id == activeID)
            let buttonTitle = isCurrent ? "\(phone.number) (Current)" : phone.number
            let action = UIAlertAction(title: buttonTitle, style: .default) { _ in
                if case .voice = mode {
                    return prompt.resume(returning: .requestVoice(phoneID: phone.id))
                }
                if case .sms = mode {
                    return prompt.resume(returning: .requestSMS(phoneID: phone.id))
                }
            }
            alert.addAction(action)
        }

        alert.addAction(UIAlertAction(title: systemLocalizedString("Cancel"), style: .cancel) { _ in
            prompt.resume(returning: .cancel)
        })

        self.presentVerificationAlert(alert, prompt: prompt)
    }
    
    @MainActor
    func resolveRevocation(certificates: [ALTX509Certificate], teamType: ALTTeamType) async throws -> RevokeDecision {
        guard self.isPresenterAvailable else {
            throw OperationError.invalidParameters("SignInFlowHandler: Cannot resolve certificate revocation because presenting view controller is unavailable")
        }

        return try await withCheckedThrowingContinuation { continuation in
            let alertController = UIAlertController(
                title: NSLocalizedString("Revoke Certificates", comment: ""),
                message: NSLocalizedString("Select iOS Development certificate(s) to revoke:", comment: ""),
                preferredStyle: .alert
            )
            
            let revokeVC = RevokeCertificatesAlertViewController(certificates: certificates, teamType: teamType)
            alertController.setValue(revokeVC, forKey: "contentViewController")
            
            let cancelAction = UIAlertAction(title: NSLocalizedString("Cancel", comment: ""), style: .cancel) { _ in
                if teamType == .free {
                    let warningAlert = UIAlertController(
                        title: NSLocalizedString("Warning", comment: ""),
                        message: NSLocalizedString("SideStore cannot manage the existing certificate without owning its private key. The apps signed with the existing certificate will expire soon unless they are resigned and renewed explicitly by SideStore.", comment: ""),
                        preferredStyle: .alert
                    )
                    warningAlert.addAction(UIAlertAction(title: NSLocalizedString("OK", comment: ""), style: .default) { _ in
                        warningAlert.dismiss(animated: true) {
                            continuation.resume(returning: .keepExisting)
                        }
                    })
                    self.present(warningAlert)
                } else {
                    continuation.resume(returning: .keepExisting)
                }
            }
            
            let isPaid = (teamType != .free && teamType != .unknown)
            let initialCount = revokeVC.getSelectedCertificates().count
            let initialTitle: String
            if isPaid {
                initialTitle = (initialCount == 0) ? "Continue Without Revoking" : "Revoke Selected (\(initialCount))"
            } else {
                initialTitle = "Revoke"
            }
            let actionStyle: UIAlertAction.Style = (isPaid && initialCount == 0) ? .default : .destructive
            let revokeAction = UIAlertAction(title: initialTitle, style: actionStyle) { _ in
                alertController.dismiss(animated: true) {
                    let selected = revokeVC.getSelectedCertificates()
                    continuation.resume(returning: .revokeSelected(selected))
                }
            }
            
            if isPaid {
                revokeAction.isEnabled = true
                revokeVC.onSelectionChanged = { selected in
                    if selected.isEmpty {
                        revokeAction.setValue(NSLocalizedString("Continue Without Revoking", comment: ""), forKey: "title")
                        revokeAction.setValue(nil, forKey: "titleTextColor")
                    } else {
                        revokeAction.setValue("Revoke Selected (\(selected.count))", forKey: "title")
                        revokeAction.setValue(UIColor.systemRed, forKey: "titleTextColor")
                    }
                }
            }
            
            alertController.addAction(cancelAction)
            alertController.addAction(revokeAction)
            
            self.present(alertController)
        }
    }
    
    @MainActor
    func resolveTeam(_ teams: [ALTTeam]) async throws -> ALTTeam {
        guard self.isPresenterAvailable else {
            throw OperationError.invalidParameters("SignInFlowHandler: Cannot resolve team selection because presenting view controller is unavailable")
        }

        return try await withCheckedThrowingContinuation { continuation in
            let storyboard = UIStoryboard(name: "Authentication", bundle: nil)
            let selectTeamViewController = storyboard.instantiateViewController(withIdentifier: "selectTeamViewController") as! SelectTeamViewController
            selectTeamViewController.teams = teams
            selectTeamViewController.completionHandler = { result in
                continuation.resume(with: result)
            }
            self.present(selectTeamViewController)
        }
    }
    
    @MainActor
    func resolvePostAuth() async {
        await withCheckedContinuation { continuation in
            var hasResumed = false
            let storyboard = UIStoryboard(name: "Authentication", bundle: nil)
            let instructionsViewController = storyboard.instantiateViewController(withIdentifier: "instructionsViewController") as! InstructionsViewController
            instructionsViewController.showsBottomButton = true
            instructionsViewController.completionHandler = {
                guard !hasResumed else {
                    debugLog("[SignInFlowHandler] resolvePostAuth completionHandler invoked more than once. Ignoring.")
                    return
                }
                hasResumed = true
                continuation.resume(returning: ())
            }
            self.present(instructionsViewController)
        }
    }
    
    @MainActor
    func resolveDeviceRegistrationErrors(_ error: Error) async -> ProvisioningErrorDecision {
        let title: String
        if error is OperationError {
            title = NSLocalizedString("Device Registration Error", comment: "")
        } else {
            title = NSLocalizedString("Developer Portal Error", comment: "")
        }

        return await withCheckedContinuation { continuation in
            let alertController = UIAlertController(
                title: title,
                message: error.localizedDescription,
                preferredStyle: .alert
            )
            
            if self.showsDoItLater {
                let retryAction = UIAlertAction(title: NSLocalizedString("Retry", comment: ""), style: .default) { _ in
                    alertController.dismiss(animated: true) {
                        continuation.resume(returning: .retry)
                    }
                }
                let laterAction = UIAlertAction(title: NSLocalizedString("Do It Later", comment: ""), style: .cancel) { _ in
                    alertController.dismiss(animated: true) {
                        continuation.resume(returning: .cancel)
                    }
                }
                alertController.addAction(retryAction)
                alertController.addAction(laterAction)
            } else {
                let cancelAction = UIAlertAction(title: NSLocalizedString("Cancel", comment: ""), style: .cancel) { _ in
                    alertController.dismiss(animated: true) {
                        continuation.resume(returning: .cancel)
                    }
                }
                
                let skipAction = UIAlertAction(title: NSLocalizedString("Skip", comment: ""), style: .default) { _ in
                    alertController.dismiss(animated: true) {
                        continuation.resume(returning: .skip)
                    }
                }
                
                let retryAction = UIAlertAction(title: NSLocalizedString("Retry", comment: ""), style: .default) { _ in
                    alertController.dismiss(animated: true) {
                        continuation.resume(returning: .retry)
                    }
                }
                
                alertController.addAction(retryAction)
                alertController.addAction(skipAction)
                alertController.addAction(cancelAction)
            }
            
            self.present(alertController)
        }
    }
    
    @MainActor
    func resolveProvisioningError(_ error: Error) async -> ProvisioningErrorDecision {
        return await withCheckedContinuation { continuation in
            let alertController = UIAlertController(
                title: NSLocalizedString("Developer Portal Error", comment: ""),
                message: error.localizedDescription,
                preferredStyle: .alert
            )
            
            if self.showsDoItLater {
                let retryAction = UIAlertAction(title: NSLocalizedString("Retry", comment: ""), style: .default) { _ in
                    alertController.dismiss(animated: true) {
                        continuation.resume(returning: .retry)
                    }
                }
                let laterAction = UIAlertAction(title: NSLocalizedString("Do It Later", comment: ""), style: .cancel) { _ in
                    alertController.dismiss(animated: true) {
                        continuation.resume(returning: .cancel)
                    }
                }
                alertController.addAction(retryAction)
                alertController.addAction(laterAction)
            } else {
                let cancelAction = UIAlertAction(title: NSLocalizedString("Cancel", comment: ""), style: .cancel) { _ in
                    alertController.dismiss(animated: true) {
                        continuation.resume(returning: .cancel)
                    }
                }
                
                let skipAction = UIAlertAction(title: NSLocalizedString("Skip", comment: ""), style: .default) { _ in
                    alertController.dismiss(animated: true) {
                        continuation.resume(returning: .skip)
                    }
                }
                
                let retryAction = UIAlertAction(title: NSLocalizedString("Retry", comment: ""), style: .default) { _ in
                    alertController.dismiss(animated: true) {
                        continuation.resume(returning: .retry)
                    }
                }
                
                alertController.addAction(cancelAction)
                alertController.addAction(skipAction)
                alertController.addAction(retryAction)
            }
            
            self.present(alertController)
        }
    }
    
    @MainActor
    func showCertificateSkipAcknowledgment() async {
        await withCheckedContinuation { continuation in
            let alertController = UIAlertController(
                title: NSLocalizedString("Certificate Setup Skipped", comment: ""),
                message: NSLocalizedString("Active signing certificate is not present and wasn't fetched/setup properly. You can complete the pending actions later or go into Settings -> Certificate Management and setup certificates manually.", comment: ""),
                preferredStyle: .alert
            )
            alertController.addAction(UIAlertAction(title: NSLocalizedString("OK", comment: ""), style: .default) { _ in
                alertController.dismiss(animated: true) {
                    continuation.resume()
                }
            })
            self.present(alertController)
        }
    }

    @MainActor
    func showDeviceRegistrationSkipAcknowledgment() async {
        await withCheckedContinuation { continuation in
            let alertController = UIAlertController(
                title: NSLocalizedString("Device Registration Skipped", comment: ""),
                message: NSLocalizedString("Your device is not yet registered under this developer team. Apps cannot be installed or refreshed until registration is completed. You can complete this later in Settings.", comment: ""),
                preferredStyle: .alert
            )
            alertController.addAction(UIAlertAction(title: NSLocalizedString("OK", comment: ""), style: .default) { _ in
                alertController.dismiss(animated: true) {
                    continuation.resume()
                }
            })
            self.present(alertController)
        }
    }
    
    @MainActor
    func resolveResign(mismatchReason: CodeSignValidationReason, context: StandaloneOperationContext) async throws -> Bool {
        guard self.isPresenterAvailable else {
            throw OperationError.invalidParameters("SignInFlowHandler: Cannot resolve resign prompt because presenting view controller is unavailable")
        }

        let isFreeTeam = try await AuthManager.shared.getAuthenticatedTeam().type == .free

        return try await withCheckedThrowingContinuation { continuation in
            var hasResumed = false
            let storyboard = UIStoryboard(name: "Authentication", bundle: nil)
            let resignViewController = storyboard.instantiateViewController(withIdentifier: "resignAltStoreViewController") as! ResignAltStoreViewController
            resignViewController.context = context
            resignViewController.mismatchReason = mismatchReason
            resignViewController.isFreeTeam = isFreeTeam ?? false
            resignViewController.completionHandler = { result in
                guard !hasResumed else {
                    debugLog("[SignInFlowHandler] resolveResign completionHandler invoked more than once. Ignoring.")
                    return
                }
                hasResumed = true
                switch result {
                case .success:
                    continuation.resume(returning: true)
                case .failure:
                    continuation.resume(returning: false)
                }
            }
            self.present(resignViewController)
        }
    }
    
    @MainActor
    func complete() async {
        if self.navigationController.presentingViewController != nil {
            self.navigationController.dismiss(animated: true)
        }
    }
    
    @MainActor
    private func present(_ viewController: UIViewController) {
        let anchorVC = self.activePresenter
        if viewController is UIAlertController {
            anchorVC?.present(viewController, animated: true)
            return
        }
        
        if self.navigationController.presentingViewController != nil {
            if self.navigationController.viewControllers.contains(viewController) {
                // Already in stack
            } else {
                viewController.navigationItem.leftBarButtonItem = nil
                self.navigationController.pushViewController(viewController, animated: true)
            }
        } else {
            self.navigationController.setViewControllers([viewController], animated: false)
            anchorVC?.present(self.navigationController, animated: true)
        }
    }

    @MainActor
    func warnOutdatedAnisetteServer() async throws -> Bool {
        guard let presenter = self.activePresenter else {
            throw OperationError.invalidParameters("SignInFlowHandler: Cannot show outdated anisette warning because presenting view controller is unavailable")
        }
        
        return await withCheckedContinuation { continuation in
            let alert = UIAlertController(title: "WARNING: Outdated anisette server", message: "We've detected you are using an older anisette server. Using this server has a higher likelihood of locking your account and causing other issues. Are you sure you want to continue?", preferredStyle: UIAlertController.Style.alert)
            alert.addAction(UIAlertAction(title: "Continue", style: UIAlertAction.Style.destructive, handler: { action in
                continuation.resume(returning: true)
            }))
            alert.addAction(UIAlertAction(title: "Cancel", style: UIAlertAction.Style.cancel, handler: { action in
                continuation.resume(returning: false)
            }))
            
            presenter.present(alert, animated: true)
        }
    }
}
