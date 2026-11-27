import Foundation
import MinimuxerCommon

enum PairingImport {
    private static let lockdownStrings = ["WiFiMACAddress", "SystemBUID", "HostID", "UDID"]
    private static let lockdownData = ["RootPrivateKey", "HostPrivateKey", "RootCertificate", "EscrowBag", "HostCertificate", "DeviceCertificate"]
    private static let remoteKeys = ["private_key", "public_key", "identifier", "alt_irk"]

    static func resolve(
        _ data: Data,
        osVersion: OperatingSystemVersion,
        supportsRemotePairing: Bool,
        preferred: PairingProtocol? = nil
    ) throws -> any PairingFile {
        guard let plist = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil) as? [String: Any] else {
            throw PairingError.invalidPlist("Expected a property-list dictionary.")
        }

        let version = (osVersion.majorVersion, osVersion.minorVersion)
        let canUseRemote = supportsRemotePairing && version >= (17, 4)
        let remoteValid = plist["private_key"].map { ($0 as? Data)?.count == 32 } == true
            && plist["public_key"].map { ($0 as? Data)?.count == 32 } == true
            && hasString("identifier", in: plist)
            && (plist["alt_irk"] == nil || (plist["alt_irk"] as? Data)?.count == 16)
        let lockdownValid = lockdownStrings.allSatisfy { hasString($0, in: plist) }
            && lockdownData.allSatisfy { (plist[$0] as? Data)?.isEmpty == false }

        let mode: PairingProtocol
        switch preferred {
        case .rppairing:
            guard canUseRemote, remoteValid else {
                throw PairingError.invalidPlist("Remote Pairing is unavailable or its record is incomplete or invalid.")
            }
            mode = .rppairing
        case .lockdown:
            guard lockdownValid else {
                throw PairingError.invalidPlist("The Lockdown record is incomplete or invalid.")
            }
            mode = .lockdown
        case .unknown:
            throw PairingError.invalidPlist("Unknown pairing protocol specified.")
        case nil:
            if canUseRemote && remoteValid && (version >= (26, 4) || !lockdownValid) {
                mode = .rppairing
            } else if lockdownValid {
                mode = .lockdown
            } else if remoteValid {
                throw PairingError.invalidPlist("Remote Pairing requires iOS 17.4 or later and a compatible device transport.")
            } else {
                throw PairingError.invalidPlist("The file has no complete, valid Lockdown or Remote Pairing record.")
            }
        }

        // Minimuxer and its native gateway receive one protocol's credentials.
        let excludedKeys = mode == .rppairing ? lockdownStrings + lockdownData : remoteKeys
        var selected = plist
        for key in excludedKeys {
            selected.removeValue(forKey: key)
        }
        let xml = try PropertyListSerialization.data(fromPropertyList: selected, format: .xml, options: 0)
        return try PairingFileParser.parse(content: String(decoding: xml, as: UTF8.self), preferred: mode)
    }

    private static func hasString(_ key: String, in plist: [String: Any]) -> Bool {
        (plist[key] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty == false
    }
}
