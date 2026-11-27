import Foundation
import MinimuxerCommon

@main
struct PairingRegression {
    // iLoader v2.4.2 merges the flat Lockdown and Remote Pairing XML dictionaries.
    // Field names and types follow idevice 0.1.68 (its Cargo.lock dependency).
    // Every value here is synthetic. The Remote identifier is a host UUID, not the UDID.
    static let lockdown: [String: Any] = [
        "WiFiMACAddress": "00:00:00:00:00:00",
        "SystemBUID": "00000000-0000-0000-0000-000000000001",
        "HostID": "00000000-0000-0000-0000-000000000002",
        "UDID": "00000000-0000000000000000",
        "DeviceCertificate": Data([0]),
        "HostCertificate": Data([0]),
        "RootCertificate": Data([0]),
        "HostPrivateKey": Data([0]),
        "RootPrivateKey": Data([0]),
        "EscrowBag": Data([0])
    ]

    static let remote: [String: Any] = [
        "identifier": "00000000-0000-0000-0000-000000000003",
        "public_key": Data(repeating: 0, count: 32),
        "private_key": Data(repeating: 1, count: 32),
        "alt_irk": Data(repeating: 2, count: 16)
    ]

    static let combined = lockdown.merging(remote) { current, _ in current }

    static func plist(_ fields: [String: Any], format: PropertyListSerialization.PropertyListFormat = .xml) throws -> Data {
        try PropertyListSerialization.data(fromPropertyList: fields, format: format, options: 0)
    }

    static func version(_ major: Int, _ minor: Int, _ patch: Int = 0) -> OperatingSystemVersion {
        OperatingSystemVersion(majorVersion: major, minorVersion: minor, patchVersion: patch)
    }

    static func require(_ condition: Bool, _ issue: String) throws {
        guard condition else { throw TestFailure(issue: issue) }
    }

    struct TestFailure: Error { let issue: String }

    static func expectRejection(_ issue: String, _ operation: () throws -> Void) throws {
        do {
            try operation()
        } catch is PairingError {
            return
        }
        throw TestFailure(issue: issue)
    }

    static func testSelection(data: Data, ios27: OperatingSystemVersion) throws {
        let selected = try PairingImport.resolve(data, osVersion: ios27, supportsRemotePairing: true)
        try require(selected.mode == .rppairing, "iOS 27.2.1 should select Remote Pairing")
        try require(selected.plist["alt_irk"] as? Data == remote["alt_irk"] as? Data, "Remote optional data was lost")
        try require(selected.plist["identifier"] as? String == remote["identifier"] as? String, "Host UUID was changed")
        try require(selected.plist["UDID"] == nil && selected.plist["HostPrivateKey"] == nil, "Remote retained Lockdown credentials")
        let reloaded = try PairingFileParser.parse(content: selected.rawContent)
        try require(reloaded.mode == .rppairing, "The persisted record should reopen without a preferred protocol")

        let cases: [(OperatingSystemVersion, Bool, PairingProtocol?, PairingProtocol)] = [
            (version(26, 4), true, nil, .rppairing),
            (version(26, 3), true, nil, .lockdown),
            (version(17, 4), true, nil, .lockdown),
            (version(17, 3), true, nil, .lockdown),
            (ios27, false, nil, .lockdown),
            (ios27, true, .lockdown, .lockdown),
            (version(17, 4), true, .rppairing, .rppairing)
        ]
        for (os, remoteSupported, preferred, expected) in cases {
            let parsed = try PairingImport.resolve(data, osVersion: os, supportsRemotePairing: remoteSupported, preferred: preferred)
            try require(parsed.mode == expected, "Unexpected protocol for \(os), supportsRemote=\(remoteSupported), preferred=\(String(describing: preferred))")
            if expected == .lockdown {
                try require(parsed.plist["private_key"] == nil && parsed.plist["alt_irk"] == nil, "Lockdown retained Remote Pairing credentials")
                let reopened = try PairingFileParser.parse(content: parsed.rawContent)
                try require(reopened.mode == .lockdown, "Lockdown record was not unambiguous after conversion")
            }
        }

        let legacy = try PairingImport.resolve(plist(lockdown), osVersion: ios27, supportsRemotePairing: true)
        try require(legacy.mode == .lockdown, "Legacy standalone Lockdown plist should still open")
        var remoteWithoutIRK = remote
        remoteWithoutIRK.removeValue(forKey: "alt_irk")
        let remoteOnly = try PairingImport.resolve(plist(remoteWithoutIRK), osVersion: version(17, 4), supportsRemotePairing: true)
        try require(remoteOnly.mode == .rppairing, "Standalone Remote Pairing should work with optional IRK omitted")
        let binary = try PairingImport.resolve(plist(combined, format: .binary), osVersion: ios27, supportsRemotePairing: true)
        try require(binary.mode == .rppairing, "Binary plists can be normalized for the native gateway")
    }

    static func testInvalidRecords(ios27: OperatingSystemVersion) throws {
        var malformed = combined
        malformed["private_key"] = "not a data field"
        let data = try plist(malformed)
        let fallback = try PairingImport.resolve(data, osVersion: ios27, supportsRemotePairing: true)
        try require(fallback.mode == .lockdown, "Invalid Remote Pairing must fall back to the valid Lockdown half")
        try expectRejection("Explicit Remote Pairing must reject malformed credentials") {
            _ = try PairingImport.resolve(data, osVersion: ios27, supportsRemotePairing: true, preferred: .rppairing)
        }

        var partial = combined
        partial.removeValue(forKey: "HostPrivateKey")
        let remoteFallback = try PairingImport.resolve(plist(partial), osVersion: version(17, 4), supportsRemotePairing: true)
        try require(remoteFallback.mode == .rppairing, "Incomplete Lockdown must fall back when Remote Pairing is available")
        try expectRejection("Remote-only input must reject unsupported devices and transports") {
            _ = try PairingImport.resolve(plist(remote), osVersion: version(17, 3), supportsRemotePairing: true)
        }
        try expectRejection("Remote-only input must reject a Lockdown-only backend") {
            _ = try PairingImport.resolve(plist(remote), osVersion: ios27, supportsRemotePairing: false)
        }
        try expectRejection("Unrecognized plist must be rejected") {
            _ = try PairingImport.resolve(plist(["identifier": "empty pairing"]), osVersion: ios27, supportsRemotePairing: true)
        }
        try expectRejection("Invalid plist must be rejected") {
            _ = try PairingImport.resolve(Data("not a plist".utf8), osVersion: ios27, supportsRemotePairing: true)
        }
    }

    static func main() throws {
        let ios27 = version(27, 2, 1)
        let data = try plist(combined)
        let content = String(decoding: data, as: UTF8.self)
        do {
            _ = try PairingFileParser.parse(content: content)
            throw TestFailure(issue: "The dependency should reproduce the reported ambiguity")
        } catch PairingError.ambiguous {
            // Exercise the actual pinned parser before applying MiniStore's selection.
        }

        try testSelection(data: data, ios27: ios27)
        try testInvalidRecords(ios27: ios27)
        print("Pairing regressions passed with the iLoader v2.4.2 export schema and pinned Minimuxer parser.")
    }
}
