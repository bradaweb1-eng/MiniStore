import Foundation

enum AnisetteRoute: Codable, Hashable, Sendable {
    case onDevice
    case remote(URL)

    var diagnosticName: String {
        switch self {
        case .onDevice: return "on-device"
        case .remote: return "remote v3"
        }
    }
}

struct StoredAppleSession: Codable, Equatable, Sendable {
    let appleID: String
    let dsid: String
    let token: String
    let createdAt: Date?
    let expiresAt: Date?
    let route: AnisetteRoute?

    func isValid(at now: Date = Date()) -> Bool {
        !appleID.isEmpty && !dsid.isEmpty && !token.isEmpty && (expiresAt.map { now < $0 } ?? true)
    }
}

enum AuthenticationFailure: LocalizedError, Equatable, Sendable {
    case http(Int)
    case pendingADI
    case providerUnavailable
    case invalidProviderResponse
    case storageUnavailable
    case signInInProgress
    case verificationAlreadyRequested
    case appleSignInFailed

    var allowsAnisetteFallback: Bool {
        switch self {
        case .http(401), .http(503), .pendingADI, .providerUnavailable: return true
        default: return false
        }
    }

    var errorDescription: String? {
        switch self {
        case .http(let status): return "Authentication service returned HTTP \(status). Try again later or check your Anisette provider."
        case .pendingADI: return "On-device Anisette provisioning is pending (−45063). Try a supported remote Anisette provider."
        case .providerUnavailable: return "The Anisette provider is unavailable. Check your connection or choose a supported HTTPS v3 provider."
        case .invalidProviderResponse: return "The Anisette provider returned an invalid response."
        case .storageUnavailable: return "The Apple session could not be accessed securely. Unlock your device and try again."
        case .signInInProgress: return "An Apple ID sign-in is already in progress."
        case .verificationAlreadyRequested: return "Apple requested verification again. Start a new sign-in when you are ready."
        case .appleSignInFailed: return "Apple sign-in could not be completed. Try again later."
        }
    }
}

struct AuthenticationRecovery {
    static func acquire<Value>(
        routes: [AnisetteRoute],
        wait: () async throws -> Void = { try await Task.sleep(nanoseconds: 500_000_000) },
        attempt: (AnisetteRoute) async throws -> Value
    ) async throws -> Value {
        let candidates = Array(routes.prefix(2))
        for (index, route) in candidates.enumerated() {
            try Task.checkCancellation()
            do {
                return try await attempt(route)
            } catch let failure as AuthenticationFailure where failure.allowsAnisetteFallback && index + 1 < candidates.count {
                try await wait()
            }
        }
        throw AuthenticationFailure.providerUnavailable
    }
}

final class VerificationRequestGate: @unchecked Sendable {
    private let lock = NSLock()
    private var requested = false
    private var accountRepairRequested = false

    var canRetryServiceFailure: Bool {
        lock.withLock { !requested && !accountRepairRequested }
    }

    func markAccountRepair() {
        lock.withLock { accountRepairRequested = true }
    }

    func claim() throws {
        try lock.withLock {
            guard !requested else { throw AuthenticationFailure.verificationAlreadyRequested }
            requested = true
        }
    }
}
