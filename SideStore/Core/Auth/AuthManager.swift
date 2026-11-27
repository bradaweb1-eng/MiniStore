//
//  AuthManager.swift
//  SideStore
//
//  Created by Magesh K on 1/8/26.
//  Copyright © 2026 SideStore. All rights reserved.
//

@preconcurrency import UIKit
import Foundation
import SideSign
import CoreData

public final class AuthManager: @unchecked Sendable {
    public static let shared = AuthManager()
    
    private var portalProxy: DeveloperPortalProxyWithAuth {
        DeveloperPortalProxy.shared as! DeveloperPortalProxyWithAuth
    }
    
    private init() {}
    
    private let signInLock = NSLock()
    private var activeSignIn: UUID?
    private var signInInvalidated = false

    public var isAuthenticated: Bool {
        (try? Keychain.shared.storedAppleSession())?.isValid() == true
    }

    public var currentAppleID: String? {
        get { (try? Keychain.shared.storedAppleSession())?.appleID ?? Keychain.shared.appleIDEmailAddress }
        set { Keychain.shared.appleIDEmailAddress = newValue }
    }

    public var password: String? {
        get { Keychain.shared.appleIDPassword }
        set { Keychain.shared.appleIDPassword = newValue }
    }

    func saveSession(_ session: ALTAppleAPISession, appleID: String, route: AnisetteRoute, attempt: UUID) throws {
        try Task.checkCancellation()
        try signInLock.withLock {
            guard activeSignIn == attempt, !signInInvalidated else { throw OperationError.cancelled }
            let record = StoredAppleSession(appleID: appleID, dsid: session.dsid, token: session.authToken, createdAt: session.creationDate, expiresAt: session.expirationDate, route: route)
            guard record.isValid() else { throw OperationError.notAuthenticated }
            try Keychain.shared.saveAppleSession(record)
        }
    }

    public func signOut(
        keepCertificate: Bool = false,
        keepAnisetteData: Bool = true,
        keepAnisetteHeaders: Bool = true,
        keepSideSignHeaders: Bool = true
    ) async {
        signInLock.withLock {
            signInInvalidated = true
            Keychain.shared.clearSignInInfo(keepAnisetteData: keepAnisetteData)
        }
        if !keepCertificate {
            debugLog("[AuthManager] Clearing signing certificate in cert manager and keychain.")
            CertificateManager.shared.clearActiveCertificate()
            debugLog("[AuthManager] Cleared signing certificate in cert manager and keychain.")

        } else {
            debugLog("[AuthManager] Preserved signing certificate in cert manager and keychain.")
        }
        debugLog("[AuthManager] Clearing account and team info in database.")
        await DatabaseManager.shared.deactivateActiveAccountAndTeam()
        debugLog("[AuthManager] Cleared account and team info in database.")

        if !keepAnisetteHeaders {
            debugLog("[AuthManager] Resetting Anisette header customizations to defaults.")
            AnisetteConfigManager.shared.resetToDefaults()
        }

        if !keepSideSignHeaders {
            debugLog("[AuthManager] Resetting SideSign header customizations to defaults.")
            SideSignConfigManager.shared.resetToDefaults()
        }

        AnisetteDataManager.shared.clearCache()
    }
    
    @discardableResult
    public func getAuthenticatedSession() async throws -> ALTAppleAPISession {
        return try await TaskChainCoalescer.shared.coalesce(key: "apple_auth_session") {
            guard let record = try Keychain.shared.storedAppleSession(), record.isValid() else {
                throw OperationError.notAuthenticated
            }
            let anisette = try await AnisetteProvider.fetch(preferred: record.route)
            let xcodeVersion = await AnisetteConfigManager.shared.resolvedXcodeVersion()
            guard try Keychain.shared.storedAppleSession() == record, record.isValid() else {
                throw OperationError.notAuthenticated
            }
            return ALTAppleAPISession(
                dsid: record.dsid,
                authToken: record.token,
                anisetteData: anisette.data,
                xcodeVersion: xcodeVersion,
                creationDate: record.createdAt,
                expirationDate: record.expiresAt
            )
        }
    }

    public func getAuthenticatedTeam() async throws -> ALTTeam {
        try await self.resolveActiveTeam()
    }

    private func resolveActiveTeam() async throws -> ALTTeam {
        try await DatabaseManager.shared.persistentContainer.performBackgroundTask { context in
            guard let dbTeam = DatabaseManager.shared.activeTeam(in: context) else {
                throw OperationError.notAuthenticated
            }
            return ALTTeam(identifier: dbTeam.identifier, name: dbTeam.name, type: dbTeam.type)
        }
    }
    
    @discardableResult
    func signIn(
        presentingViewController: UIViewController? = nil,
        skipDeviceRegistration: Bool = false,
        skipCertificateProvisioning: Bool = false,
        skipResign: Bool = false,
        skipHowTos: Bool = false
    ) async throws -> SignInResult {
        let attempt = UUID()
        try signInLock.withLock {
            guard activeSignIn == nil else { throw AuthenticationFailure.signInInProgress }
            activeSignIn = attempt
            signInInvalidated = false
        }
        defer { signInLock.withLock { activeSignIn = nil } }
        let dbBackgroundContext = DatabaseManager.shared.persistentContainer.newBackgroundContext()
        let signInFlowHandler = SignInFlowHandler(presentingViewController: presentingViewController) {
            self.signInLock.withLock {
                if self.activeSignIn == attempt { self.signInInvalidated = true }
            }
        }
        let context = StandaloneOperationContext(
            steps: .signIn,
            dbBackgroundContext: dbBackgroundContext
        )
        
        let signInOperation = try SignInOperation(
            context: context,
            signInHandler: signInFlowHandler,
            attempt: attempt,
            skipDeviceRegistration: skipDeviceRegistration,
            skipCertificateProvisioning: skipCertificateProvisioning,
            skipResign: skipResign,
            skipHowTos: skipHowTos
        )
        return try await signInOperation.execute()
    }
    
    
    // Developer Portal Operations
    public func signIn(appleID: String, 
                       password: String, 
                       anisetteData: ALTAnisetteData, 
                       xcodeVersion: String, 
                       machinePassword: String? = nil,
                       accountRepairHandler: DeveloperPortal.AccountRepairHandler = DeveloperPortal.defaultAccountRepairHandler,
                       verificationHandler: DeveloperPortal.VerificationHandler?) async throws -> (ALTAccount, ALTAppleAPISession) 
    {
        return try await self.portalProxy.signIn(
            appleID: appleID, 
            password: password, 
            anisetteData: anisetteData, 
            xcodeVersion: xcodeVersion, 
            machinePassword: machinePassword,
            accountRepairHandler: accountRepairHandler, 
            verificationHandler: verificationHandler
        )
    }
}

fileprivate extension DatabaseManager {
    //TODO: this is not clean, but for now this should be fine, ie we should later make this proper async instead of blocking
    func deactivateActiveAccountAndTeam() async {
        guard self.isStarted else {
            debugLog("[AuthManager] DatabaseManager is not started. Skipping CoreData active account/team deactivation.")
            return
        }
        let bgContext = self.persistentContainer.newBackgroundContext()
        await bgContext.perform {
            if let account = self.activeAccount(in: bgContext) {
                account.isActiveAccount = false
            }
            if let team = self.activeTeam(in: bgContext) {
                team.isActiveTeam = false
            }
            do {
                try bgContext.save()
            } catch {
                debugLog("[AuthManager] Failed to save CoreData context when deactivating active account and team: \(error)")
            }
        }
        
        await self.viewContext.perform {
            self.viewContext.processPendingChanges()
            self.viewContext.refreshAllObjects()
        }
    }
}
