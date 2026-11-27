//
//  CertificateProvisioningFlow.swift
//  SideStore
//
//  Created by Magesh K on 13/09/26.
//  Copyright © 2026 SideStore. All rights reserved.
//

@preconcurrency import UIKit
import Foundation
import SideSign

protocol CertificateProvisioningHandler: AnyObject, Sendable {
    func importExistingCertificate() async throws -> ALTCertificate?
    func resolveProvisioningError(_ error: Error) async -> ProvisioningErrorDecision
}

final class CertificateProvisioningFlow: @unchecked Sendable {
    weak var handler: CertificateProvisioningHandler?
    let skipCertificateProvisioning: Bool
    private(set) var portalCertificates: [ALTX509Certificate]?
    
    init(handler: CertificateProvisioningHandler? = nil, skipCertificateProvisioning: Bool = false) {
        self.handler = handler
        self.skipCertificateProvisioning = skipCertificateProvisioning
    }
    
    func resolveCertificate(for team: ALTTeam) async throws -> ALTCertificate? {
        while true {
            do {
                return try await self.performCertificateResolution(for: team)
            } catch is CancellationError {
                throw CancellationError()
            } catch {
                if let handler = self.handler {
                    let decision = await handler.resolveProvisioningError(error)
                    switch decision {
                    case .retry:
                        continue
                    case .skip:
                        return nil
                    case .cancel:
                        throw OperationError.cancelled
                    }
                } else {
                    throw error
                }
            }
        }
    }
    
    private func performCertificateResolution(for team: ALTTeam) async throws -> ALTCertificate? {
        let activeCert = CertificateManager.shared.activeCertificate?.certificate
        let isCustomCert = activeCert?.data.map { data in
            let details = parseCertificate(derData: data)
            return !details.subject.contains(team.identifier) && !details.issuer.contains(team.identifier)
        } ?? false
        
        if isCustomCert {
            debugLog("[CertificateProvisioningFlow] Custom active certificate detected (Subject OU mismatch with Team ID '\(team.identifier)'). Bypassing portal fetch.")
            return activeCert
        } else if self.skipCertificateProvisioning {
            return activeCert
        } else {
            guard let certificate = try await self.fetchCertificate(for: team) else { return nil }
            try CertificateManager.shared.setActiveCertificate(certificate)
            return certificate
        }
    }
    
    func fetchPortalCertificates(for team: ALTTeam) async throws -> [ALTX509Certificate] {
        if let cached = self.portalCertificates {
            return cached
        }
        let fetched = try await DeveloperPortalProxy.shared.fetchCertificates(team: team)
        self.portalCertificates = fetched
        return fetched
    }
    
    private func fetchCertificate(for team: ALTTeam) async throws -> ALTCertificate? {
        let registered = try await DeveloperPortalProxy.shared.fetchCertificates(team: team)
        self.portalCertificates = registered
        let manager = CertificateManager.shared

        // The executable's signature is authoritative. Generic iLoader installs may omit ALTCertificateID.
        if let running = manager.getSigningCertificate(at: Bundle.Info.activeBundleURL),
           let portal = Self.matchingCertificate(running, in: registered),
           let identity = manager.getSignableCertificate(for: running.serialNumber, fallbackPassword: portal.machineIdentifier),
           let validated = try? Self.validate(identity, in: registered) {
            return validated
        }

        if let active = manager.activeCertificate?.certificate,
           let validated = try? Self.validate(active, in: registered) {
            return validated
        }

        if registered.isEmpty {
            return try await self.requestCertificate(for: team)
        }

        // An existing public certificate is not enough to sign. Keep it registered
        // and ask for its identity instead of trying to free a slot by revocation.
        guard let handler, let imported = try await handler.importExistingCertificate() else { return nil }
        return try Self.validate(imported, in: registered)
    }

    private static func matchingCertificate(_ certificate: ALTX509Certificate, in registered: [ALTX509Certificate]) -> ALTX509Certificate? {
        guard let der = certificate.data.flatMap(getDERData) else { return nil }
        return registered.first { $0.data.flatMap(getDERData) == der }
    }

    private static func validate(_ identity: ALTCertificate, in registered: [ALTX509Certificate]) throws -> ALTCertificate {
        guard !identity.privateKey.isEmpty, let der = identity.data.flatMap(getDERData) else {
            throw CertificateImportError.invalidIdentity
        }
        let portal = matchingCertificate(identity.x509, in: registered)
        try CertificateIdentityImport.requireMatch(der, portalCertificate: portal?.data.flatMap(getDERData), validFrom: identity.creationDate, expiresAt: identity.expiryDate)
        var validated = identity
        validated.machineIdentifier = portal?.machineIdentifier
        return validated
    }

    private func requestCertificate(for team: ALTTeam) async throws -> ALTCertificate {
        let deviceName = await UIDevice.current.name
        let accountName = team.account?.firstName ?? team.name
        let machineName = "SideStore - \(accountName)'s \(deviceName)"
        debugLog("[CertificateProvisioningFlow] Requesting certificate for machineName '\(machineName)'...")

        do {
            let newPortalCertificate = try await DeveloperPortalProxy.shared.createCertificate(machineName: machineName, team: team)
            debugLog("[CertificateProvisioningFlow] Successfully requested new portal certificate (Serial: \(newPortalCertificate.serialNumber)).")
            
            let portalCertificates = try await DeveloperPortalProxy.shared.fetchCertificates(team: team)
            self.portalCertificates = portalCertificates

            let finalCert: ALTCertificate
            if let fullX509 = portalCertificates.first(where: { $0.serialNumber.lowercased() == newPortalCertificate.serialNumber.lowercased() }) {
                finalCert = ALTCertificate(x509: fullX509, privateKey: newPortalCertificate.privateKey)
            } else {
                finalCert = newPortalCertificate
            }

            return finalCert
        } catch {
            debugLog("[CertificateProvisioningFlow] requestCertificate: Failed with error: \(error)")
            throw error
        }
    }
    
}
