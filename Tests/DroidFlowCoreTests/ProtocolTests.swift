import XCTest
import CryptoKit
import Security
@testable import DroidFlowCore

final class ProtocolTests: XCTestCase {
    let device = "11111111-1111-4111-8111-111111111111"
    let session = "22222222-2222-4222-8222-222222222222"
    let now: Int64 = 1_760_000_000_000
    var fixtures: URL {
        URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().appendingPathComponent("protocol/v1/fixtures")
    }
    func message(sequence: Int64 = 1) -> Envelope {
        Envelope(type: "heartbeat", deviceId: device, sessionId: session, sequence: sequence,
                 payload: ["sentAt": .number(Double(now))], timestamp: now)
    }
    func testSharedContractFixtures() throws {
        struct Fixture: Decodable { let file: String; let valid: Bool }
        let cases = try JSONDecoder().decode([Fixture].self, from: Data(contentsOf: fixtures.appendingPathComponent("cases.json")))
        for test in cases {
            let data = try Data(contentsOf: fixtures.appendingPathComponent(test.file))
            if test.valid { XCTAssertNoThrow(try Envelope.parse(data), test.file) }
            else { XCTAssertThrowsError(try Envelope.parse(data), test.file) }
        }
    }
    func testRoundTrip() throws {
        let data = try JSONEncoder().encode(message())
        XCTAssertEqual(try Envelope.parse(data).type, "heartbeat")
    }
    func testOversized() { XCTAssertThrowsError(try Envelope.parse(Data(repeating: 32, count: 65_537))) }
    func testDuplicateIsNotAppliedTwice() throws {
        var guardState = SessionGuard(deviceId: device, sessionId: session)
        let m = message()
        XCTAssertTrue(try guardState.accept(m, now: now))
        XCTAssertFalse(try guardState.accept(m, now: now))
    }
    func testDuplicateWithChangedContentRejected() throws {
        var guardState = SessionGuard(deviceId: device, sessionId: session)
        let m = message()
        _ = try guardState.accept(m, now: now)
        let changed = Envelope(type: m.type, deviceId: device, sessionId: session, sequence: 2,
                               payload: m.payload, id: m.id, timestamp: now)
        XCTAssertThrowsError(try guardState.accept(changed, now: now))
    }
    func testOutOfOrderRejected() throws {
        var state = SessionGuard(deviceId: device, sessionId: session)
        _ = try state.accept(message(sequence: 2), now: now)
        XCTAssertThrowsError(try state.accept(message(), now: now))
    }
    func testUnauthorizedDeviceRejected() {
        var state = SessionGuard(deviceId: UUID().uuidString, sessionId: session)
        XCTAssertThrowsError(try state.accept(message(), now: now))
    }
    func testWrongSessionRejected() {
        var state = SessionGuard(deviceId: device, sessionId: UUID().uuidString)
        XCTAssertThrowsError(try state.accept(message(), now: now))
    }
    func testStaleMessageRejected() {
        var state = SessionGuard(deviceId: device, sessionId: session)
        XCTAssertThrowsError(try state.accept(message(), now: now + 120_001))
    }
    func testFutureMessageRejected() {
        var state = SessionGuard(deviceId: device, sessionId: session)
        XCTAssertThrowsError(try state.accept(message(), now: now - 120_001))
    }
    func testRateLimit() throws {
        var state = SessionGuard(deviceId: device, sessionId: session)
        for n in 1...30 { XCTAssertTrue(try state.accept(message(sequence: Int64(n)), now: now)) }
        XCTAssertThrowsError(try state.accept(message(sequence: 31), now: now))
        XCTAssertTrue(try state.accept(message(sequence: 32), now: now + 1_000))
    }
    func testSignatureAndChallengeBinding() throws {
        let key = P256.Signing.PrivateKey()
        let proof = AuthenticationProof.data(serverId: device, sessionId: session, nonce: "nonce", deviceId: device)
        let signature = try key.signature(for: proof).derRepresentation
        XCTAssertTrue(AuthenticationProof.verify(publicKey: key.publicKey.x963Representation, signature: signature, message: proof))
        XCTAssertFalse(AuthenticationProof.verify(publicKey: key.publicKey.x963Representation, signature: signature, message: proof + Data([0])))
    }
    func testMalformedSignatureRejected() {
        XCTAssertFalse(AuthenticationProof.verify(publicKey: Data(), signature: Data(), message: Data()))
    }
    func testConstantTimeSecretEquality() {
        XCTAssertTrue(AuthenticationProof.constantTimeEqual(Data([1, 2]), Data([1, 2])))
        XCTAssertFalse(AuthenticationProof.constantTimeEqual(Data([1, 2]), Data([2, 1])))
        XCTAssertFalse(AuthenticationProof.constantTimeEqual(Data([1]), Data([1, 2])))
    }
    func testBackoffBounded() {
        XCTAssertEqual(ReconnectPolicy.delay(attempt: 0, jitter: 0), 0.5)
        XCTAssertEqual(ReconnectPolicy.delay(attempt: 100, jitter: 1), 60)
    }
    func testPathTraversalRejected() {
        for name in ["../secret", "/tmp/file", "a\\b", ".hidden", "a:b", "", "..", "a\0b"] {
            XCTAssertThrowsError(try TransferSafety.validateFilename(name), name)
        }
        XCTAssertNoThrow(try TransferSafety.validateFilename("photo 1.jpg"))
    }
    func testStreamingFileIntegrity() throws {
        let file = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: file) }
        try Data("abc".utf8).write(to: file)
        XCTAssertEqual(try TransferSafety.sha256(file: file), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    }
    func testCertificateHasMatchingPublicKeyAndValidSelfSignature() throws {
        let testKey = P256.Signing.PrivateKey()
        let key = try XCTUnwrap(SecKeyCreateWithData(testKey.x963Representation as CFData,
            [kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom, kSecAttrKeyClass: kSecAttrKeyClassPrivate,
             kSecAttrKeySizeInBits: 256] as CFDictionary, nil))
        let data = try LocalCertificate.create(key: key)
        let cert = try XCTUnwrap(SecCertificateCreateWithData(nil, data as CFData))
        var trust: SecTrust?
        XCTAssertEqual(SecTrustCreateWithCertificates(cert, SecPolicyCreateBasicX509(), &trust), errSecSuccess)
        let t = try XCTUnwrap(trust)
        SecTrustSetAnchorCertificates(t, [cert] as CFArray)
        SecTrustSetAnchorCertificatesOnly(t, true)
        SecTrustSetNetworkFetchAllowed(t, false)
        XCTAssertTrue(SecTrustEvaluateWithError(t, nil))
        let pub = try XCTUnwrap(SecCertificateCopyKey(cert))
        XCTAssertEqual(SecKeyCopyExternalRepresentation(pub, nil) as Data?, SecKeyCopyExternalRepresentation(SecKeyCopyPublicKey(key)!, nil) as Data?)
    }
    func testPairingExpiryAndPin() throws {
        let code = PairingCode(serverId: device, host: "mac.local", port: 1234,
            certificateSHA256: String(repeating: "a", count: 64), secret: Data(repeating: 1, count: 32).base64EncodedString(), expiresAt: now + 120_000)
        XCTAssertNoThrow(try code.validate(now: now))
        XCTAssertThrowsError(try code.validate(now: now + 120_001))
    }
}
