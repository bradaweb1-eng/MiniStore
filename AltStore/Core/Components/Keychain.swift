//
//  Keychain.swift
//  AltStore
//
//  Created by Riley Testut on 6/4/19.
//  Copyright © 2019 Riley Testut. All rights reserved.
//

import Foundation
private import KeychainAccess
import SideSign

@propertyWrapper
public struct KeychainItem<Value>
{
    public let key: String
    
    public var wrappedValue: Value? {
        get {
            switch Value.self
            {
            case is Data.Type: return try? Keychain.shared.keychain.getData(self.key) as? Value
            case is String.Type: return try? Keychain.shared.keychain.getString(self.key) as? Value
            default: return nil
            }
        }
        set {
            switch Value.self
            {
            case is Data.Type: Keychain.shared.keychain[data: self.key] = newValue as? Data
            case is String.Type: Keychain.shared.keychain[self.key] = newValue as? String
            default: break
            }
        }
    }
    
    public init(key: String)
    {
        self.key = key
    }
}

public class Keychain
{
    public static let shared = Keychain()
    
    fileprivate let keychain = KeychainAccess.Keychain(service: Bundle.Info.appbundleIdentifier)
                                            .accessibility(.afterFirstUnlock)
                                            .synchronizable(true)
    
    private let appleSessionLock = NSRecursiveLock()
    private let deviceCredentials = KeychainAccess.Keychain(service: Bundle.Info.appbundleIdentifier + ".device-auth")
        .accessibility(.afterFirstUnlockThisDeviceOnly)
        .synchronizable(false)

    struct RemoteAnisetteState: Codable {
        let identifier: UUID
        let blob: Data
    }

    func storedAppleSession() throws -> StoredAppleSession? {
        appleSessionLock.lock()
        defer { appleSessionLock.unlock() }
        do {
            if let data = try deviceCredentials.getData("appleSession") {
                return try JSONDecoder().decode(StoredAppleSession.self, from: data)
            }
            guard let appleID = try keychain.getString("appleIDEmailAddress"),
                  let dsid = try keychain.getString("appleIDAdsid"),
                  let token = try keychain.getString("appleIDXcodeToken") else { return nil }
            let legacy = StoredAppleSession(appleID: appleID, dsid: dsid, token: token, createdAt: nil, expiresAt: nil, route: nil)
            try saveAppleSession(legacy)
            return legacy
        } catch {
            throw AuthenticationFailure.storageUnavailable
        }
    }

    func saveAppleSession(_ session: StoredAppleSession) throws {
        appleSessionLock.lock()
        defer { appleSessionLock.unlock() }
        do {
            try deviceCredentials.set(try JSONEncoder().encode(session), key: "appleSession")
            for key in ["appleIDEmailAddress", "appleIDAdsid", "appleIDXcodeToken", "appleIDPassword"] {
                try? keychain.remove(key)
            }
        } catch {
            throw AuthenticationFailure.storageUnavailable
        }
    }

    func remoteAnisetteState(for url: URL) throws -> RemoteAnisetteState? {
        do {
            guard let data = try deviceCredentials.getData("anisette.v3." + url.absoluteString) else { return nil }
            return try JSONDecoder().decode(RemoteAnisetteState.self, from: data)
        } catch {
            throw AuthenticationFailure.storageUnavailable
        }
    }

    func saveRemoteAnisetteState(_ state: RemoteAnisetteState, for url: URL) throws {
        do {
            try deviceCredentials.set(try JSONEncoder().encode(state), key: "anisette.v3." + url.absoluteString)
        } catch {
            throw AuthenticationFailure.storageUnavailable
        }
    }

    @KeychainItem(key: "appleIDEmailAddress")
    public var appleIDEmailAddress: String?
    
    @KeychainItem(key: "appleIDPassword")
    public var appleIDPassword: String?
    
    @KeychainItem(key: "appleIDAdsid")
    public var appleIDAdsid: String?
    
    @KeychainItem(key: "appleIDXcodeToken")
    public var appleIDXcodeToken: String?
    
    @KeychainItem(key: "signingCertificate")
    public var signingCertificate: Data?
    
    @KeychainItem(key: "signingCertificatePassword")
    public var signingCertificatePassword: String?
    
    // TODO: mahee96: remove legacy keys in later versions after 0.6.4 coz by now our migrations should be effectively moved all
    // Legacy
    @KeychainItem(key: "signingCertificatePrivateKey")
    public var signingCertificatePrivateKey: Data?
    
    // TODO: mahee96: remove legacy keys in later versions after 0.6.4 coz by now our migrations should be effectively moved all
    // Legacy
    @KeychainItem(key: "signingCertificateSerialNumber")
    public var signingCertificateSerialNumber: String?
    
    @KeychainItem(key: "identifier")
    public var identifier: String?
    
    @KeychainItem(key: "adiPb")
    public var adiPb: String?

    @KeychainItem(key: "deviceUDID")
    public var deviceUDID: String?

    private let signingCredentials = KeychainAccess.Keychain(service: Bundle.Info.appbundleIdentifier + ".device-signing")
        .accessibility(.afterFirstUnlockThisDeviceOnly)
        .synchronizable(false)

    struct SigningIdentity: Codable {
        let data: Data
        let password: String?
    }

    func activeSigningIdentity() throws -> SigningIdentity? {
        if let data = try signingCredentials.getData("activeIdentity") {
            return try JSONDecoder().decode(SigningIdentity.self, from: data)
        }
        guard let signingCertificate else { return nil }
        return SigningIdentity(data: signingCertificate, password: signingCertificatePassword)
    }

    func saveActiveSigningIdentity(_ identity: SigningIdentity) throws {
        try signingCredentials.set(try JSONEncoder().encode(identity), key: "activeIdentity")
        try? keychain.remove("signingCertificate")
        try? keychain.remove("signingCertificatePassword")
    }

    // MARK: - Dynamic Imported Certificates Storage

    public subscript(certificateSerial serial: String) -> Data? {
        get {
            let key = "importedCert_" + serial
            return (try? signingCredentials.getData(key)) ?? (try? keychain.getData(key))
        }
        set {
            let key = "importedCert_" + serial
            do {
                if let data = newValue {
                    try signingCredentials.set(data, key: key)
                } else {
                    try signingCredentials.remove(key)
                }
                try keychain.remove(key)
            } catch {
                debugLog("[Keychain] Could not update local signing certificate storage.")
            }
        }
    }

    private init()
    {
        self.migrateLegacyKeychainItems()
    }
    
    private func migrateLegacyKeychainItems()
    {
        let signingCertificateKey   = "signingCertificate"
        let privateKeyKey           = "signingCertificatePrivateKey"
        let serialNumberKey         = "signingCertificateSerialNumber"
        
        // 1. Check if signingCertificate contains data and is NOT a PKCS#12 archive
        guard let certData = try? self.keychain.getData(signingCertificateKey), !certData.isPKCS12 else { return }
        
        // 2. Check if we have the private key
        guard let privateKey = try? self.keychain.getData(privateKeyKey) else { return }
        
        // 3. Load the raw certificate and pair with private key
        guard let x509 = ALTX509Certificate(data: certData) else { return }
        let cert = ALTCertificate(x509: x509, privateKey: privateKey)
        
        // 4. Create PKCS12 data structure
        do {
            let p12Data = try cert.unencryptedP12Data()
            // 5. Store the new PKCS12 format in signingCertificate slot
            try self.keychain.set(p12Data, key: signingCertificateKey)
            try self.keychain.set("", key: "signingCertificatePassword")
            
            // 6. Clear legacy keys
            try self.keychain.remove(privateKeyKey)
            try self.keychain.remove(serialNumberKey)
            
            debugLog("[Keychain] Successfully migrated legacy certificate and private key to PKCS12 format and cleared legacy keys.")
        } catch {
            debugLog("[Keychain] Failed to migrate legacy certificate to PKCS12 format: \(error)")
        }
    }
    
    public func clearCertificates()
    {
        try? signingCredentials.remove("activeIdentity")
        // Legacy
        self.signingCertificatePrivateKey = nil
        self.signingCertificateSerialNumber = nil

        self.signingCertificate = nil
        self.signingCertificatePassword = nil
        
        debugLog("[Keychain] Cleared signing certificate & private key from Keychain.")
    }
    
    public func clearSignInInfo(keepAnisetteData: Bool = true)
    {
        appleSessionLock.lock()
        defer { appleSessionLock.unlock() }
        debugLog("[Keychain] Clearing sign-in info from Keychain (keepAnisetteData: \(keepAnisetteData))...")
        
        try? deviceCredentials.remove("appleSession")
        self.appleIDEmailAddress = nil
        self.appleIDPassword = nil
        self.appleIDAdsid = nil
        self.appleIDXcodeToken = nil
        debugLog("[Keychain] Cleared Apple ID credentials & tokens (email, password, adsid, xcodeToken).")

        if !keepAnisetteData {
            try? deviceCredentials.removeAll()
            self.adiPb = nil
            debugLog("[Keychain] Cleared Anisette ADI data (adiPb).")
        } else {
            debugLog("[Keychain] Preserved Anisette ADI data (adiPb).")
        }
        
        debugLog("[Keychain] Cleared sign-in info from Keychain.")
    }

    public func clearAll()
    {
        debugLog("[Keychain] Clearing all Keychain items related to this instance...")
        try? self.keychain.removeAll()
        try? signingCredentials.removeAll()
        try? deviceCredentials.removeAll()
        debugLog("[Keychain] All Keychain items cleared.")
    }
}
