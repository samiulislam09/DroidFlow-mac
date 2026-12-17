// Command Line Tools smoke checks. Full suite remains in Tests/ and requires XCTest/Xcode.
import Foundation
import CryptoKit
import Security
import DroidFlowCore

func check(_ condition: @autoclosure () throws -> Bool, _ label: String) throws {
    guard try condition() else { throw NSError(domain: "CoreSmokeCheck: \(label)", code: 1) }
}
func rejects(_ action: () throws -> Void) -> Bool {
    do { try action(); return false } catch { return true }
}
struct Fixture: Decodable { let file: String; let valid: Bool }
func verify() throws {
    let root = URL(fileURLWithPath: CommandLine.arguments[1])
    let fixtures = root.appendingPathComponent("protocol/v1/fixtures")
    let cases = try JSONDecoder().decode([Fixture].self, from: Data(contentsOf: fixtures.appendingPathComponent("cases.json")))
    for fixture in cases {
        let data = try Data(contentsOf: fixtures.appendingPathComponent(fixture.file))
        try check(((try? Envelope.parse(data)) != nil) == fixture.valid, fixture.file)
    }
    let now: Int64 = 1_760_000_000_000
    let device = "11111111-1111-4111-8111-111111111111"
    let session = "22222222-2222-4222-8222-222222222222"
    let probe = try PhoneSession(serverId: device, now: now)
    let challenge = try JSONEncoder().encode(probe.drain()[0])
    try PhoneSession.validateLocalChallenge(challenge, serverId: device, now: now + 1)
    try check(rejects { try PhoneSession.validateLocalChallenge(challenge, serverId: session, now: now) }, "wrong listener")
    try check(rejects { try PhoneSession.validateLocalChallenge(challenge, serverId: device, now: now + 15_000) }, "stale challenge")
    try check(probe.peer == nil, "local check cannot grant trust")
    let message = Envelope(type: "heartbeat", deviceId: device, sessionId: session, sequence: 1,
                           payload: ["sentAt": .number(Double(now))], timestamp: now)
    var state = SessionGuard(deviceId: device, sessionId: session)
    try check(try state.accept(message, now: now), "first delivery")
    try check(try !state.accept(message, now: now), "duplicate suppressed")
    var unauthorized = SessionGuard(deviceId: UUID().uuidString, sessionId: session)
    try check(rejects { _ = try unauthorized.accept(message, now: now) }, "device binding")
    var expired = SessionGuard(deviceId: device, sessionId: session)
    try check(rejects { _ = try expired.accept(message, now: now + 120_001) }, "freshness")
    try check(rejects { _ = try Envelope.parse(Data(repeating: 32, count: 65_537)) }, "frame limit")
    let key = P256.Signing.PrivateKey()
    let proof = AuthenticationProof.data(serverId: device, sessionId: session, nonce: "nonce", deviceId: device)
    let signature = try key.signature(for: proof).derRepresentation
    try check(AuthenticationProof.verify(publicKey: key.publicKey.x963Representation, signature: signature, message: proof), "signature")
    try check(!AuthenticationProof.verify(publicKey: key.publicKey.x963Representation, signature: signature, message: proof + Data([0])), "changed proof")
    // Import an ephemeral test key explicitly; do not invoke Keychain-backed key generation.
    var securityError: Unmanaged<CFError>?
    guard let securityKey = SecKeyCreateWithData(key.x963Representation as CFData,
        [kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom, kSecAttrKeyClass: kSecAttrKeyClassPrivate,
         kSecAttrKeySizeInBits: 256] as CFDictionary, &securityError) else {
        throw securityError?.takeRetainedValue() ?? NSError(domain: "EphemeralTestKey", code: 1)
    }
    let certData = try LocalCertificate.create(key: securityKey)
    if let path = ProcessInfo.processInfo.environment["DF_TEST_CERT_DER"] {
        try certData.write(to: URL(fileURLWithPath: path), options: .atomic)
    }
    guard let certificate = SecCertificateCreateWithData(nil, certData as CFData) else {
        throw NSError(domain: "CertificateDecode", code: 1)
    }
    guard let certificateKey = SecCertificateCopyKey(certificate),
          let rawCertificateKey = SecKeyCopyExternalRepresentation(certificateKey, nil) as Data? else {
        throw NSError(domain: "CertificatePublicKey", code: 1)
    }
    try check(rawCertificateKey == key.publicKey.x963Representation, "certificate key binding")
    if let path = ProcessInfo.processInfo.environment["DF_CONTROL_CERT_DER"] {
        guard let control = SecCertificateCreateWithData(nil, try Data(contentsOf: URL(fileURLWithPath: path)) as CFData)
        else { throw NSError(domain: "Control certificate decode", code: 1) }
        var controlTrust: SecTrust?
        guard SecTrustCreateWithCertificates(control, SecPolicyCreateBasicX509(), &controlTrust) == errSecSuccess,
              let controlTrust else { throw NSError(domain: "Control trust creation", code: 1) }
        SecTrustSetAnchorCertificates(controlTrust, [control] as CFArray)
        SecTrustSetAnchorCertificatesOnly(controlTrust, true)
        SecTrustSetNetworkFetchAllowed(controlTrust, false)
        var controlError: CFError?
        if !SecTrustEvaluateWithError(controlTrust, &controlError) {
            throw controlError ?? NSError(domain: "Control trust", code: 1)
        }
        print("PASS: independent control certificate")
    }
    // System trust is a separate integration check; it failed with OSStatus -26276 in
    // the managed environment. Keep it explicit and mandatory in the full XCTest suite.
    if CommandLine.arguments.contains("--system-trust") {
        var trust: SecTrust?
        try check(SecTrustCreateWithCertificates(certificate, SecPolicyCreateBasicX509(), &trust) == errSecSuccess, "trust creation")
        guard let trust else { throw NSError(domain: "CertificateTrust", code: 1) }
        SecTrustSetAnchorCertificates(trust, [certificate] as CFArray)
        SecTrustSetAnchorCertificatesOnly(trust, true)
        SecTrustSetNetworkFetchAllowed(trust, false)
        var trustError: CFError?
        guard SecTrustEvaluateWithError(trust, &trustError) else {
            throw trustError ?? NSError(domain: "SystemTrust", code: 1)
        }
    }
    for name in ["../secret", "/tmp/file", "a\\b", ".hidden", "a:b", "", "..", "a\0b"] {
        try check(rejects { try TransferSafety.validateFilename(name) }, "unsafe filename")
    }
    try TransferSafety.validateFilename("photo 1.jpg")
    let file = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    defer { try? FileManager.default.removeItem(at: file) }
    try Data("abc".utf8).write(to: file)
    try check(try TransferSafety.sha256(file: file) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", "stream integrity")
    print("PASS: \(cases.count) contract fixtures; delivery, binding, freshness, limits, signatures, certificate encoding/key binding and transfer safety smoke checks (system trust is a separate integration check)")
}

do {
    try verify()
} catch {
    fputs("FAIL: \(error)\n", stderr)
    exit(1)
}
