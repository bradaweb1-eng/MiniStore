//
//  StandaloneExecutionHandler.swift
//  SideStore
//
//  Created by Magesh K on 8/9/26.
//  Copyright © 2026 SideStore. All rights reserved.
//

import Foundation
import SideSign

protocol AnisetteServerHandler: AnyObject {
    func warnOutdatedAnisetteServer() async throws -> Bool
}

enum ProvisioningErrorDecision {
    case retry
    case cancel
    case skip
}

protocol SignInHandler: AnyObject, CertificateProvisioningHandler, DeviceProvisioningHandler, CodeSignValidationHandler {
    func credentials() async throws -> (String, String)
    func verificationCode(for request: TwoFactorRequest) async throws -> TwoFactorResponse
    func accountRepair(url: URL, message: String) async -> AccountRepairDecision
    func handleSignInResult(_ result: Result<(ALTAccount, ALTAppleAPISession), Error>) async
    
    func resolveTeam(_ teams: [ALTTeam]) async throws -> ALTTeam
    func resolveProvisioningError(_ error: Error) async -> ProvisioningErrorDecision
    func resolvePostAuth() async
    
    func showCertificateSkipAcknowledgment() async
    func showDeviceRegistrationSkipAcknowledgment() async
    
    func complete() async
}

