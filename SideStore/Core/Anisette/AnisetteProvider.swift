import Foundation
import AnisetteKit
import SideSign

struct AcquiredAnisette: Sendable {
    let data: ALTAnisetteData
    let route: AnisetteRoute
}

enum AnisetteProvider {
    private static let serializer = TaskChainSerializer()
    private static let defaultV3 = URL(string: "https://new.ani.sidestore.io")!

    static func fetch(preferred: AnisetteRoute? = nil) async throws -> AcquiredAnisette {
        try await serializer.serialize {
            let remote = configuredRemote()
            let onDevice = UserDefaults.standard.useOnDeviceAnisette
            let disabledRotation = UserDefaults.standard.disableAnisetteRotation
            let offline = UserDefaults.standard.isAnisetteOfflineMode
            let useDefault = !offline && UserDefaults.standard.menuAnisetteURL.isEmpty
            let configured = remote ?? (useDefault ? defaultV3 : nil)
            let first = preferred ?? (onDevice ? .onDevice : configured.map(AnisetteRoute.remote))
            guard let first else { throw AuthenticationFailure.providerUnavailable }
            let backup: AnisetteRoute? = first == .onDevice ? configured.map(AnisetteRoute.remote) : .remote(defaultV3)
            let fallbackAllowed = preferred == nil && !offline && (first == .onDevice || !disabledRotation)
            let routes = fallbackAllowed && backup != first ? [first] + [backup].compactMap { $0 } : [first]
            return try await AuthenticationRecovery.acquire(routes: routes) { route in
                do {
                    let data: ALTAnisetteData
                    switch route {
                    case .onDevice:
                        guard await OnDeviceAnisetteManager.shared.isReady() else {
                            throw AuthenticationFailure.providerUnavailable
                        }
                        data = try await OnDeviceAnisetteManager.shared.fetchAnisetteData()
                    case .remote(let url):
                        data = try await fetchRemote(url: url)
                    }
                    return AcquiredAnisette(data: data, route: route)
                } catch {
                    try Task.checkCancellation()
                    let failure = classify(error)
                    debugLog("[Authentication] Anisette \(route.diagnosticName): \(failure)")
                    throw failure
                }
            }
        }
    }

    static func fallbackAfterAppleUnavailable(from route: AnisetteRoute) -> AnisetteRoute? {
        guard route == .onDevice, !UserDefaults.standard.isAnisetteOfflineMode else { return nil }
        if let configured = configuredRemote() { return .remote(configured) }
        return UserDefaults.standard.menuAnisetteURL.isEmpty ? .remote(defaultV3) : nil
    }

    private static func configuredRemote() -> URL? {
        let value = UserDefaults.standard.menuAnisetteURL
        if !UserDefaults.standard.disableAnisetteRotation,
           value == AppConstants.Anisette.Servers.defaultServerURL {
            return defaultV3
        }
        return secureURL(value)
    }

    private static func secureURL(_ raw: String) -> URL? {
        guard let parts = URLComponents(string: raw), parts.scheme?.lowercased() == "https", parts.host?.isEmpty == false,
              parts.user == nil, parts.password == nil, parts.query == nil, parts.fragment == nil else { return nil }
        return parts.url
    }

    private static func fetchRemote(url: URL) async throws -> ALTAnisetteData {
        guard let url = secureURL(url.absoluteString) else { throw AuthenticationFailure.providerUnavailable }
        let provider = RemoteAnisetteV3(baseURL: url)
        do {
            let profile = try await provider.clientInfo()
            let state = try Keychain.shared.remoteAnisetteState(for: url)
            let identifier = state?.identifier ?? UUID()
            let directory = FileManager.default.temporaryDirectory.appendingPathComponent("MiniStoreAnisette", isDirectory: true)
            let client = try AnisetteClient(provisioningDir: directory, clientInfo: profile.clientInfo, userAgent: profile.userAgent, provider: provider)
            let headers = AnisetteRequestHeaders().with {
                $0.clientInfo = profile.clientInfo
                $0.userAgent = profile.userAgent
            }
            let result: (headers: [String: String], newBlob: Data?)
            do {
                result = try await client.getAnisetteData(identifier: identifier, storage: .memory(existingBlob: state?.blob), headers: headers)
            } catch {
                // Reprovision a rejected cached record once, without changing the provider or identifier.
                guard state != nil, classify(error) == .http(401) else { throw error }
                try Task.checkCancellation()
                result = try await client.getAnisetteData(identifier: identifier, storage: .memory(), headers: headers)
            }
            let anisette = try AnisetteDataManager.validateAndCreateAnisetteData(from: result.headers)
            if let blob = result.newBlob {
                try Keychain.shared.saveRemoteAnisetteState(.init(identifier: identifier, blob: blob), for: url)
            }
            await provider.close()
            return anisette
        } catch {
            await provider.close()
            throw error
        }
    }

    private static func classify(_ error: Error) -> AuthenticationFailure {
        if let failure = error as? AuthenticationFailure { return failure }
        if let native = error as? AnisetteKit.AnisetteError {
            switch native {
            case .httpError(let status, _): return .http(status)
            case .adiError(-45063, _): return .pendingADI
            default: return .invalidProviderResponse
            }
        }
        if let remote = error as? SideSign.AnisetteError, case .badServerResponse(let status, _) = remote {
            return .http(status)
        }
        if let network = error as? URLError, [.timedOut, .cannotConnectToHost, .cannotFindHost, .networkConnectionLost, .notConnectedToInternet].contains(network.code) {
            return .providerUnavailable
        }
        return .invalidProviderResponse
    }
}
