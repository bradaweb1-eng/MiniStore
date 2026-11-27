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

        try await testTrustedDeviceVerification()
        let repair = VerificationRequestGate()
        repair.markAccountRepair()
        try require(!repair.canRetryServiceFailure, "503 cannot restart an account repair flow")

        let now = Date(timeIntervalSince1970: 100)
        let record = StoredAppleSession(appleID: "test@example.invalid", dsid: "testDSID", token: "synthetic-token", createdAt: now, expiresAt: now.addingTimeInterval(60), route: remote)
        let decoded = try JSONDecoder().decode(StoredAppleSession.self, from: JSONEncoder().encode(record))
        try require(decoded == record && decoded.isValid(at: now), "Persisted session and provider should round trip")
        try require(!decoded.isValid(at: now.addingTimeInterval(60)), "Expired token must not be reused")
        print("Authentication recovery, limits, trusted-device 2FA sequence, and session expiration passed.")
    }

    static func testTrustedDeviceVerification() async throws {
        let gate = VerificationRequestGate()
        try require(gate.canRetryServiceFailure, "503 may be retried before verification")

        // Match the SideSign order: choose delivery, Apple pushes the approval
        // notification, then SideSign calls back again for the six-digit code.
        let delivery = try await gate.respond { "trustedDevice" }
        try require(delivery == "trustedDevice", "Delivery choice was lost")
        try require(!gate.canRetryServiceFailure, "Do not switch Anisette while Apple sends the code")
        let firstCode = try await gate.respond {
            try require(!gate.canRetryServiceFailure, "Do not switch Anisette while code entry is open")
            do {
                _ = try await gate.respond { "overlapping dialog" }
                throw TestError.failed("An overlapping prompt should be rejected")
            } catch AuthenticationFailure.verificationPromptInProgress { }
            // Synthetic code keeps a leading zero, as a String throughout.
            return "012345"
        }
        try require(firstCode == "012345", "The same request must reach and return from code entry")
        try require(!gate.canRetryServiceFailure, "Do not switch Anisette while Apple validates the code")

        let retryCode = try await gate.respond { "012346" }
        try require(retryCode == "012346", "Apple may request another code after rejecting the first")
        let pushedCode = try await VerificationRequestGate().respond { "012347" }
        try require(pushedCode == "012347", "Already-sent push may go directly to code entry")

        do {
            _ = try await gate.respond { () async throws -> String in throw CancellationError() }
            throw TestError.failed("Cancelled prompt must not yield a code")
        } catch is CancellationError { }
        try require(!gate.canRetryServiceFailure, "Cancellation must not reopen provider recovery")
    }

}
