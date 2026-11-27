import Foundation
import AnisetteKit

// One v3 exchange per instance. A failure between SPIM and PTM closes its socket.
actor RemoteAnisetteV3: AnisetteDataProvider {
    nonisolated var requiresLocalLibraries: Bool { false }

    private final class RejectRedirects: NSObject, URLSessionTaskDelegate, Sendable {
        func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest) async -> URLRequest? { nil }
    }

    private let baseURL: URL
    private let session: URLSession
    private var socket: URLSessionWebSocketTask?
    private var socketDeadline: Task<Void, Never>?

    init(baseURL: URL) {
        self.baseURL = baseURL
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 8
        config.timeoutIntervalForResource = 12
        self.session = URLSession(configuration: config, delegate: RejectRedirects(), delegateQueue: nil)
    }

    func close() {
        socketDeadline?.cancel()
        socket?.cancel(with: .goingAway, reason: nil)
        session.invalidateAndCancel()
    }

    func clientInfo() async throws -> (clientInfo: String, userAgent: String) {
        let json = try await request("client_info")
        guard let info = json["client_info"], let agent = json["user_agent"],
              Self.isHeaderValue(info), Self.isHeaderValue(agent) else {
            throw AuthenticationFailure.invalidProviderResponse
        }
        return (info, agent)
    }

    func getAnisetteHeaders(libDir: String, provisioningDir: String, identifier: [UInt8], adiPb: [UInt8]) async throws -> AnisetteDataResponse {
        let payload = ["identifier": Self.hex(identifier), "adi_pb": Data(adiPb).base64EncodedString()]
        let json = try await request("get_headers", payload: payload)
        guard json["result"] != "GetHeadersError" else { throw AuthenticationFailure.http(401) }
        return try AnisetteDataResponse(from: json)
    }

    func startProvision(libDir: String, provisioningDir: String, identifier: [UInt8], spim: [UInt8]) async throws -> (cpim: Data, session: UInt32) {
        var components = URLComponents(url: endpoint("provisioning_session"), resolvingAgainstBaseURL: false)
        components?.scheme = "wss"
        guard let url = components?.url else { throw AuthenticationFailure.invalidProviderResponse }
        let socket = self.session.webSocketTask(with: url)
        self.socket = socket
        socket.resume()
        socketDeadline = Task {
            do {
                try await Task.sleep(nanoseconds: 20_000_000_000)
                socket.cancel(with: .goingAway, reason: nil)
            } catch { }
        }

        for _ in 0..<4 {
            let json = try await receive(socket)
            switch json["result"] {
            case "GiveIdentifier": try await send(["identifier": Self.hex(identifier)], to: socket)
            case "GiveStartProvisioningData": try await send(["spim": Data(spim).base64EncodedString()], to: socket)
            case "GiveEndProvisioningData":
                guard let encoded = json["cpim"], let data = Data(base64Encoded: encoded), !data.isEmpty else {
                    throw AuthenticationFailure.invalidProviderResponse
                }
                return (data, 1)
            default: throw AuthenticationFailure.invalidProviderResponse
            }
        }
        throw AuthenticationFailure.invalidProviderResponse
    }

    func endProvision(libDir: String, provisioningDir: String, identifier: [UInt8], session: UInt32, ptm: [UInt8], tk: [UInt8]) async throws -> Data {
        guard session == 1, let socket else { throw AuthenticationFailure.invalidProviderResponse }
        try await send(["ptm": Data(ptm).base64EncodedString(), "tk": Data(tk).base64EncodedString()], to: socket)
        let json = try await receive(socket)
        guard json["result"] == "ProvisioningSuccess", let encoded = json["adi_pb"],
              let blob = Data(base64Encoded: encoded), !blob.isEmpty else {
            throw AuthenticationFailure.invalidProviderResponse
        }
        return blob
    }

    private func endpoint(_ path: String) -> URL {
        baseURL.appendingPathComponent("v3").appendingPathComponent(path)
    }

    private func request(_ path: String, payload: [String: String]? = nil) async throws -> [String: String] {
        var request = URLRequest(url: endpoint(path), cachePolicy: .reloadIgnoringLocalCacheData)
        if let payload {
            request.httpMethod = "POST"
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
            request.httpBody = try JSONEncoder().encode(payload)
        }
        let (data, response) = try await session.data(for: request)
        guard let http = response as? HTTPURLResponse else { throw AuthenticationFailure.invalidProviderResponse }
        guard (200..<300).contains(http.statusCode) else { throw AuthenticationFailure.http(http.statusCode) }
        return try Self.decodeResponse(data)
    }

    private func send(_ payload: [String: String], to socket: URLSessionWebSocketTask) async throws {
        try await socket.send(.string(String(decoding: JSONEncoder().encode(payload), as: UTF8.self)))
    }

    private func receive(_ socket: URLSessionWebSocketTask) async throws -> [String: String] {
        switch try await socket.receive() {
        case .data(let data): return try Self.decodeResponse(data)
        case .string(let text): return try Self.decodeResponse(Data(text.utf8))
        @unknown default: throw AuthenticationFailure.invalidProviderResponse
        }
    }

    private static func decodeResponse(_ data: Data) throws -> [String: String] {
        guard let fields = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw AuthenticationFailure.invalidProviderResponse
        }
        return fields.compactMapValues { $0 as? String }
    }

    private static func hex(_ bytes: [UInt8]) -> String {
        bytes.map { String(format: "%02x", $0) }.joined()
    }

    private static func isHeaderValue(_ value: String) -> Bool {
        !value.isEmpty && value.utf8.count <= 1024 && value.utf8.allSatisfy { (32...126).contains($0) }
    }
}
