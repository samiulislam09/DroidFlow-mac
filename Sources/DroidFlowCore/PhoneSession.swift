import Foundation
import CryptoKit

public struct PhoneIdentity: Codable, Identifiable, Equatable {
    public let id: String
    public let name: String
    public let publicKey: Data
    public var fingerprint: String {
        SHA256.hash(data: publicKey).map { String(format: "%02x", $0) }.joined()
    }
}

/// Owned by the listener's main actor. One challenge per TLS connection.
/// The invitation is shared across all connections, never copied into a session.
public final class PhoneSession {
    /// The listener check ends here. No invitation or authentication proof is needed.
    public static func validateLocalChallenge(_ data: Data, serverId: String, now: Int64) throws {
        let frame = try Envelope.parse(data)
        guard frame.type == "auth.challenge", frame.deviceId == serverId, frame.sequence == 1
        else { throw WireError.unauthorized }
        let challenge = try frame.decode(Challenge.self)
        guard challenge.serverId == serverId else { throw WireError.unauthorized }
        guard frame.timestamp <= now, frame.timestamp > now - 15_000, challenge.expiresAt > now,
              challenge.expiresAt == frame.timestamp + 15_000 else { throw WireError.expired }
    }

    public enum Event {
        case approve(PhoneIdentity)
        case connected(PhoneIdentity)
        case snapshot(DeviceInfo)
        case idle
    }

    public let id = UUID().uuidString.lowercased()
    private let serverId: String
    private let nonce: String
    private var deadline: Int64
    private var outgoing: Int64 = 0
    private var incoming: SessionGuard?
    private var candidate: PhoneIdentity?
    public private(set) var peer: PhoneIdentity?
    public private(set) var replies = [Envelope]()
    private var lastSend: Int64 = 0

    public init(serverId: String, now: Int64) throws {
        self.serverId = serverId
        nonce = SymmetricKey(size: .bits256).withUnsafeBytes { Data($0).base64EncodedString() }
        deadline = now + 15_000
        try send("auth.challenge", Challenge(nonce: nonce, serverId: serverId,
                                             expiresAt: deadline, versions: ["1.0"]), now)
    }

    private func send<T: Encodable>(_ type: String, _ value: T, _ now: Int64) throws {
        outgoing += 1
        replies.append(Envelope(type: type, deviceId: serverId, sessionId: id, sequence: outgoing,
                                payload: try fields(value), timestamp: now))
        lastSend = now
    }

    public func drain() -> [Envelope] {
        defer { replies.removeAll() }
        return replies
    }

    public func tick(now: Int64) throws {
        guard now < deadline else { throw WireError.expired }
        if peer != nil, now - lastSend >= 30_000 {
            try send("heartbeat", Heartbeat(sentAt: now), now)
        }
    }

    public func approve(now: Int64, persist: (PhoneIdentity) throws -> Void) throws -> Event {
        guard let candidate, now < deadline else { throw WireError.expired }
        self.candidate = nil
        try persist(candidate)
        try send("pairing.confirm", PairingConfirmation(approved: true), now)
        return try connect(candidate, now)
    }

    private func connect(_ phone: PhoneIdentity, _ now: Int64) throws -> Event {
        peer = phone
        deadline = now + 75_000
        try send("auth.accepted", Accepted(capabilities: ["device.info"]), now)
        return .connected(phone)
    }

    public func receive(_ data: Data, now: Int64, trusted: [PhoneIdentity],
                        invitation: inout PairingCode?) throws -> Event {
        guard now < deadline, candidate == nil else { throw WireError.unauthorized }
        let frame = try Envelope.parse(data)
        if incoming == nil {
            incoming = SessionGuard(deviceId: frame.deviceId, sessionId: id)
        }
        guard let fresh = try incoming?.accept(frame, now: now) else { throw WireError.unauthorized }
        if let peer {
            guard trusted.contains(peer) else { throw WireError.unauthorized }
            if fresh { deadline = now + 75_000 }
            switch frame.type {
            case "heartbeat": return .idle
            case "device.info":
                let info = try frame.decode(DeviceInfo.self)
                guard info.capabilities == ["device.info"] else { throw WireError.unauthorized }
                try send("ack", Acknowledgement(messageId: frame.id), now)
                return fresh ? .snapshot(info) : .idle
            default: throw WireError.unsupported
            }
        }

        guard fresh, frame.sequence == 1, ["auth.proof", "pairing.request"].contains(frame.type)
        else { throw WireError.unauthorized }
        let proof = try frame.decode(Authentication.self)
        let bytes = AuthenticationProof.data(serverId: serverId, sessionId: id, nonce: nonce, deviceId: frame.deviceId)
        guard let key = Data(base64Encoded: proof.publicKey),
              let signature = Data(base64Encoded: proof.signature),
              AuthenticationProof.verify(publicKey: key, signature: signature, message: bytes)
        else { throw WireError.unauthorized }

        if frame.type == "auth.proof" {
            guard proof.secret == nil,
                  let known = trusted.first(where: { $0.id == frame.deviceId && $0.publicKey == key })
            else { throw WireError.unauthorized }
            return try connect(known, now)
        }
        guard let code = invitation, code.serverId == serverId, now < code.expiresAt,
              let expected = Data(base64Encoded: code.secret), let supplied = Data(base64Encoded: proof.secret ?? ""),
              AuthenticationProof.constantTimeEqual(expected, supplied),
              !trusted.contains(where: { $0.id == frame.deviceId && $0.publicKey != key })
        else { throw WireError.unauthorized }
        invitation = nil
        deadline = code.expiresAt
        let phone = PhoneIdentity(id: frame.deviceId, name: proof.name, publicKey: key)
        candidate = phone
        return .approve(phone)
    }
}
