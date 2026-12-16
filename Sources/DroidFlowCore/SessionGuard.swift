import Foundation
import CryptoKit

/// One instance per authenticated connection. Access from the connection's serial executor.
public struct SessionGuard {
    public let deviceId: String
    public let sessionId: String
    private var sequence: Int64 = 0
    private var seen = [String: Data]()
    private var windowStart: Int64 = 0
    private var count = 0
    public init(deviceId: String, sessionId: String) { self.deviceId = deviceId; self.sessionId = sessionId }
    /// Returns false for an identical retransmission so callers can ACK without reapplying it.
    public mutating func accept(_ message: Envelope, now: Int64) throws -> Bool {
        guard message.deviceId == deviceId, message.sessionId == sessionId else { throw WireError.unauthorized }
        guard message.timestamp >= now - 120_000, message.timestamp <= now + 120_000 else { throw WireError.expired }
        if now - windowStart >= 1_000 { windowStart = now; count = 0 }
        count += 1
        guard count <= 30 else { throw WireError.rateLimited }
        let encoder = JSONEncoder(); encoder.outputFormatting = .sortedKeys
        let digest = Data(SHA256.hash(data: try encoder.encode(message)))
        if let previous = seen[message.id] {
            guard previous == digest else { throw WireError.replay }
            return false
        }
        guard message.sequence > sequence else { throw WireError.replay }
        guard seen.count < 100_000 else { throw WireError.expired } // reconnect before unbounded growth
        sequence = message.sequence; seen[message.id] = digest
        return true
    }
}

public enum AuthenticationProof {
    public static func data(serverId: String, sessionId: String, nonce: String, deviceId: String) -> Data {
        Data("DroidFlow/1.0\n\(serverId)\n\(sessionId)\n\(nonce)\n\(deviceId)".utf8)
    }
    public static func verify(publicKey: Data, signature: Data, message: Data) -> Bool {
        guard let key = try? P256.Signing.PublicKey(x963Representation: publicKey),
              let signature = try? P256.Signing.ECDSASignature(derRepresentation: signature) else { return false }
        return key.isValidSignature(signature, for: message)
    }
    public static func constantTimeEqual(_ a: Data, _ b: Data) -> Bool {
        guard a.count == b.count else { return false }
        return zip(a, b).reduce(UInt8(0)) { $0 | ($1.0 ^ $1.1) } == 0
    }
}

public enum ReconnectPolicy {
    public static func delay(attempt: Int, jitter: Double) -> Double {
        min(60, pow(2, Double(min(6, max(0, attempt))))) * (0.5 + min(1, max(0, jitter)) * 0.5)
    }
}

public enum TransferSafety {
    public static func validateFilename(_ name: String) throws {
        guard !name.isEmpty, name.utf8.count <= 240, name != ".", name != "..",
              !name.hasPrefix("."), !name.contains(where: { $0 == "/" || $0 == "\\" || $0 == ":" || $0.asciiValue.map({ $0 < 32 || $0 == 127 }) == true })
        else { throw WireError.malformed }
    }
    public static func sha256(file: URL) throws -> String {
        let handle = try FileHandle(forReadingFrom: file)
        defer { try? handle.close() }
        var hash = SHA256()
        while let chunk = try handle.read(upToCount: 65_536), !chunk.isEmpty { hash.update(data: chunk) }
        return hash.finalize().map { String(format: "%02x", $0) }.joined()
    }
}
