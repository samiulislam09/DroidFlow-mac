import Foundation

public enum WireError: Error, Equatable {
    case oversized, malformed, version, expired, replay, unauthorized, rateLimited, unsupported
}

public struct Envelope: Codable, Sendable {
    public var protocolVersion = "1.0"
    public let id: String
    public let type: String
    public let timestamp: Int64
    public let deviceId: String
    public let sessionId: String
    public let sequence: Int64
    public let payload: [String: JSONValue]

    public init(type: String, deviceId: String, sessionId: String, sequence: Int64,
                payload: [String: JSONValue], id: String = UUID().uuidString.lowercased(),
                timestamp: Int64 = Int64(Date().timeIntervalSince1970 * 1000)) {
        self.type = type; self.deviceId = deviceId; self.sessionId = sessionId
        self.sequence = sequence; self.payload = payload; self.id = id; self.timestamp = timestamp
    }

    public func decode<T: Decodable>(_ type: T.Type) throws -> T {
        try JSONDecoder().decode(type, from: JSONEncoder().encode(payload))
    }

    public static func parse(_ data: Data) throws -> Envelope {
        guard data.count <= 65_536 else { throw WireError.oversized }
        let value = try JSONDecoder().decode(Self.self, from: data)
        guard value.protocolVersion == "1.0" else { throw WireError.version }
        guard UUID(uuidString: value.id) != nil, UUID(uuidString: value.deviceId) != nil,
              UUID(uuidString: value.sessionId) != nil, value.sequence > 0, value.sequence <= 9_007_199_254_740_991,
              value.type.utf8.count <= 64 else { throw WireError.malformed }
        try value.validatePayload()
        return value
    }

    public func validatePayload() throws {
        switch type {
        case "auth.challenge":
            let p = try decode(Challenge.self)
            guard Data(base64Encoded: p.nonce)?.count == 32, UUID(uuidString: p.serverId) != nil,
                  p.versions.contains("1.0") else { throw WireError.malformed }
        case "auth.proof", "pairing.request":
            let p = try decode(Authentication.self)
            guard Data(base64Encoded: p.publicKey)?.count == 65,
                  let signature = Data(base64Encoded: p.signature), (8...80).contains(signature.count),
                  !p.name.isEmpty, p.name.utf8.count <= 128,
                  p.secret.map({ Data(base64Encoded: $0)?.count == 32 }) ?? true else { throw WireError.malformed }
            guard type != "pairing.request" || p.secret != nil else { throw WireError.malformed }
        case "auth.accepted":
            guard try decode(Accepted.self).capabilities.count <= 32 else { throw WireError.malformed }
        case "pairing.confirm": _ = try decode(PairingConfirmation.self)
        case "device.info": try decode(DeviceInfo.self).validate()
        case "device.capabilities":
            guard try decode(Capabilities.self).enabled.count <= 32 else { throw WireError.malformed }
        case "heartbeat": _ = try decode(Heartbeat.self)
        case "ack":
            guard UUID(uuidString: try decode(Acknowledgement.self).messageId) != nil else { throw WireError.malformed }
        case "error":
            guard try decode(ProtocolFailure.self).code.utf8.count <= 64 else { throw WireError.malformed }
        default: throw WireError.unsupported // Reserved feature payloads are not advertised or dispatched yet.
        }
    }
}

public enum JSONValue: Codable, Sendable, Equatable {
    case string(String), number(Double), bool(Bool), object([String: JSONValue]), array([JSONValue]), null
    public init(from decoder: Decoder) throws {
        let c = try decoder.singleValueContainer()
        if c.decodeNil() { self = .null }
        else if let b = try? c.decode(Bool.self) { self = .bool(b) }
        else if let s = try? c.decode(String.self) { self = .string(s) }
        else if let n = try? c.decode(Double.self) { self = .number(n) }
        else if let a = try? c.decode([JSONValue].self) { self = .array(a) }
        else { self = .object(try c.decode([String: JSONValue].self)) }
    }
    public func encode(to encoder: Encoder) throws {
        var c = encoder.singleValueContainer()
        switch self {
        case .string(let v): try c.encode(v)
        case .number(let v): try c.encode(v)
        case .bool(let v): try c.encode(v)
        case .array(let v): try c.encode(v)
        case .object(let v): try c.encode(v)
        case .null: try c.encodeNil()
        }
    }
}

public func fields<T: Encodable>(_ value: T) throws -> [String: JSONValue] {
    try JSONDecoder().decode([String: JSONValue].self, from: JSONEncoder().encode(value))
}

public struct Challenge: Codable, Sendable {
    public let nonce: String
    public let serverId: String
    public let expiresAt: Int64
    public let versions: [String]
}
public struct Authentication: Codable, Sendable {
    public let publicKey: String
    public let signature: String
    public let name: String
    public let secret: String?
}
public struct Accepted: Codable, Sendable {
    public let capabilities: [String]
    public init(capabilities: [String]) { self.capabilities = capabilities }
}
public struct DeviceInfo: Codable, Sendable {
    public let name: String
    public let manufacturer: String
    public let model: String
    public let androidVersion: String
    public let batteryPercent: Int
    public let charging: Bool
    public let network: String
    public let availableStorage: Int64
    public let capabilities: [String]
    public func validate() throws {
        guard (0...100).contains(batteryPercent), availableStorage >= 0,
              [name, manufacturer, model, androidVersion, network].allSatisfy({ $0.utf8.count <= 256 }),
              capabilities.count <= 32 else { throw WireError.malformed }
    }
}
public struct Acknowledgement: Codable, Sendable {
    public let messageId: String
    public init(messageId: String) { self.messageId = messageId }
}
public struct ProtocolFailure: Codable, Sendable { public let code: String; public let messageId: String? }
public struct Heartbeat: Codable, Sendable { public let sentAt: Int64 }
public struct Capabilities: Codable, Sendable { public let enabled: [String] }
public struct PairingConfirmation: Codable, Sendable { public let approved: Bool }
public struct NotificationPayload: Codable, Sendable {
    public let key: String; public let packageName: String; public let appName: String
    public let title: String; public let body: String; public let postedAt: Int64
    public let group: String?; public let actions: [NotificationAction]
}
public struct NotificationAction: Codable, Sendable { public let id: String; public let title: String; public let inlineReply: Bool }
public struct NotificationControl: Codable, Sendable { public let key: String; public let actionId: String?; public let reply: String? }
public struct SMSMessage: Codable, Sendable {
    public let id: String; public let threadId: String; public let address: String
    public let body: String; public let date: Int64; public let incoming: Bool
    public let read: Bool; public let status: String; public let subscriptionId: Int?
}
public struct SMSPage: Codable, Sendable { public let messages: [SMSMessage]; public let cursor: String? }
public struct SMSSend: Codable, Sendable { public let address: String; public let body: String; public let subscriptionId: Int? }
public struct PageRequest: Codable, Sendable { public let cursor: String?; public let limit: Int }
public struct Contact: Codable, Sendable { public let id: String; public let name: String; public let numbers: [String]; public let avatarTransferId: String? }
public struct ContactPage: Codable, Sendable { public let contacts: [Contact]; public let cursor: String?; public let revision: String }
public struct CallState: Codable, Sendable {
    public let id: String; public let state: String; public let number: String?; public let name: String?
    public let startedAt: Int64?; public let controls: [String]; public let audioRoute: String
}
public struct CallControl: Codable, Sendable { public let callId: String?; public let action: String; public let number: String? }
public struct ClipboardPayload: Codable, Sendable { public let text: String; public let originId: String; public let sensitive: Bool }
public struct FileOffer: Codable, Sendable { public let transferId: String; public let filename: String; public let size: Int64; public let sha256: String; public let mimeType: String }
public struct FileProgress: Codable, Sendable { public let transferId: String; public let offset: Int64 }
public struct BatteryStatus: Codable, Sendable { public let percent: Int; public let charging: Bool }
public struct NetworkStatus: Codable, Sendable { public let type: String; public let metered: Bool }

public struct PairingCode: Codable, Sendable {
    public let version: String
    public let serverId: String
    public let host: String
    public let port: UInt16
    public let certificateSHA256: String
    public let secret: String
    public let expiresAt: Int64
    public init(serverId: String, host: String, port: UInt16, certificateSHA256: String, secret: String, expiresAt: Int64) {
        version = "1.0"; self.serverId = serverId; self.host = host; self.port = port
        self.certificateSHA256 = certificateSHA256; self.secret = secret; self.expiresAt = expiresAt
    }
    public func validate(now: Int64) throws {
        guard version == "1.0", UUID(uuidString: serverId) != nil, port > 0,
              !host.isEmpty, host.utf8.count <= 253, !host.contains(where: { "/?#@\r\n".contains($0) }),
              certificateSHA256.count == 64, certificateSHA256.allSatisfy({ $0.isHexDigit }),
              Data(base64Encoded: secret)?.count == 32 else { throw WireError.malformed }
        guard expiresAt > now, expiresAt - now <= 300_000 else { throw WireError.expired }
    }
}
