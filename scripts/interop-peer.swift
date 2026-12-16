// Offline counterpart to the Android interopPeer test task. Never use real trust material.
import CryptoKit
import DroidFlowCore
import Foundation
import Security

func output(_ line: String) {
    print(line)
    fflush(stdout)
}

func readFrame() throws -> Data {
    guard let line = readLine() else { throw WireError.malformed }
    return Data(line.utf8)
}

func flush(_ session: PhoneSession) throws {
    for envelope in session.drain() {
        output(String(decoding: try JSONEncoder().encode(envelope), as: UTF8.self))
    }
}

func verify() throws {
    let now = Int64(Date().timeIntervalSince1970 * 1000)
    let server = UUID().uuidString.lowercased()
    let key = P256.Signing.PrivateKey()
    guard let privateKey = SecKeyCreateWithData(key.x963Representation as CFData, [
        kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom,
        kSecAttrKeyClass: kSecAttrKeyClassPrivate, kSecAttrKeySizeInBits: 256
    ] as CFDictionary, nil) else { throw WireError.malformed }
    let certificate = try LocalCertificate.create(key: privateKey)
    let pin = SHA256.hash(data: certificate).map { String(format: "%02x", $0) }.joined()
    let code = PairingCode(serverId: server, host: "192.168.1.2", port: 50000, certificateSHA256: pin,
                           secret: Data(repeating: 7, count: 32).base64EncodedString(), expiresAt: now + 120_000)
    output(String(decoding: try JSONEncoder().encode(code), as: UTF8.self))
    output(certificate.base64EncodedString())
    var invitation: PairingCode? = code
    var trusted = [PhoneIdentity]()
    let first = try PhoneSession(serverId: server, now: now)
    try flush(first)
    let request = try readFrame()
    guard case .approve = try first.receive(request, now: now, trusted: [], invitation: &invitation),
          first.peer == nil, invitation == nil else { throw WireError.unauthorized }
    _ = try first.approve(now: now) { trusted.append($0) }
    try flush(first)
    guard case .snapshot(let info) = try first.receive(readFrame(), now: now, trusted: trusted, invitation: &invitation),
          info.batteryPercent == 55 else { throw WireError.malformed }
    guard case .idle = try first.receive(readFrame(), now: now + 5000, trusted: trusted, invitation: &invitation)
    else { throw WireError.replay }
    try flush(first)

    let next = try PhoneSession(serverId: server, now: now)
    try flush(next)
    guard case .connected = try next.receive(readFrame(), now: now, trusted: trusted, invitation: &invitation)
    else { throw WireError.unauthorized }
    try flush(next)
    _ = try next.receive(readFrame(), now: now + 31_000, trusted: trusted, invitation: &invitation)
    try next.tick(now: now + 31_000)
    try flush(next)
    let revoked = try PhoneSession(serverId: server, now: now)
    try flush(revoked)
    let proof = try readFrame()
    do {
        _ = try revoked.receive(proof, now: now, trusted: [], invitation: &invitation)
        throw WireError.replay
    } catch WireError.unauthorized { output("revoked") }
}

do { try verify() } catch { fputs("Swift peer failed: \(error)\n", stderr); exit(1) }
