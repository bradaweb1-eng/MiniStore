import Foundation

@main
struct AuthRegression {
    enum TestError: Error { case failed(String) }

    static func require(_ condition: Bool, _ label: String) throws {
        if !condition { throw TestError.failed(label) }
    }

    static func main() async throws {
        let remote = AnisetteRoute.remote(URL(string: "https://example.invalid")!)
        for failure in [AuthenticationFailure.http(401), .http(503), .pendingADI] {
            var attempts: [AnisetteRoute] = []
            let route = try await AuthenticationRecovery.acquire(routes: [.onDevice, remote], wait: {}) { route in
                attempts.append(route)
                if route == .onDevice { throw failure }
                return route
            }
            try require(route == remote && attempts == [.onDevice, remote], "Recoverable failure \(failure)")
        }

        var attempts = 0
        do {
            _ = try await AuthenticationRecovery.acquire(routes: [.onDevice, remote, .onDevice], wait: {}) { _ -> Bool in
                attempts += 1
                throw AuthenticationFailure.http(503)
            }
            throw TestError.failed("Expected the last failure")
        } catch AuthenticationFailure.http(503) { }
        try require(attempts == 2, "Only two providers may be attempted")

        for failure in [AuthenticationFailure.http(429), .invalidProviderResponse, .storageUnavailable] {
            attempts = 0
            do {
                _ = try await AuthenticationRecovery.acquire(routes: [.onDevice, remote], wait: {}) { _ -> Bool in
                    attempts += 1
                    throw failure
                }
                throw TestError.failed("Expected non-retryable failure")
            } catch let actual as AuthenticationFailure where actual == failure { }
            try require(attempts == 1, "Non-retryable failure attempted another provider")
        }

        let gate = VerificationRequestGate()
        try require(gate.canRetryServiceFailure, "503 may be retried before verification")
        try gate.claim()
        try require(!gate.canRetryServiceFailure, "503 cannot restart a verification flow")
        let repair = VerificationRequestGate()
        repair.markAccountRepair()
        try require(!repair.canRetryServiceFailure, "503 cannot restart an account repair flow")
        do {
            try gate.claim()
            throw TestError.failed("Second verification prompt was allowed")
        } catch AuthenticationFailure.verificationAlreadyRequested { }

        let now = Date(timeIntervalSince1970: 100)
        let record = StoredAppleSession(appleID: "test@example.invalid", dsid: "testDSID", token: "synthetic-token", createdAt: now, expiresAt: now.addingTimeInterval(60), route: remote)
        let decoded = try JSONDecoder().decode(StoredAppleSession.self, from: JSONEncoder().encode(record))
        try require(decoded == record && decoded.isValid(at: now), "Persisted session and provider should round trip")
        try require(!decoded.isValid(at: now.addingTimeInterval(60)), "Expired token must not be reused")
        print("Authentication recovery, limits, verification gate, and session expiration passed.")
    }
}
