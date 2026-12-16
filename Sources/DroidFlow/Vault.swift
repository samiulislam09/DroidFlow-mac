import Foundation
import Security
import CryptoKit
import DroidFlowCore

struct TrustedDevice: Codable, Identifiable {
    let id: String
    let name: String
    let publicKey: Data
    let pairedAt: Date
    var capabilities: [String]
}

enum Vault {
    static let service = "org.droidflow.mac"
    static func read(_ account: String) throws -> Data? {
        var result: CFTypeRef?
        let status = SecItemCopyMatching([kSecClass: kSecClassGenericPassword, kSecAttrService: service,
            kSecAttrAccount: account, kSecReturnData: true, kSecMatchLimit: kSecMatchLimitOne] as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess else { throw NSError(domain: NSOSStatusErrorDomain, code: Int(status)) }
        return result as? Data
    }
    static func write(_ data: Data, account: String) throws {
        let query = [kSecClass: kSecClassGenericPassword, kSecAttrService: service, kSecAttrAccount: account] as CFDictionary
        var status = SecItemUpdate(query, [kSecValueData: data] as CFDictionary)
        if status == errSecItemNotFound {
            status = SecItemAdd([kSecClass: kSecClassGenericPassword, kSecAttrService: service, kSecAttrAccount: account,
                kSecValueData: data, kSecAttrAccessible: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly] as CFDictionary, nil)
        }
        guard status == errSecSuccess else { throw NSError(domain: NSOSStatusErrorDomain, code: Int(status)) }
    }
    static func identity() throws -> (SecIdentity, String) {
        let label = "org.droidflow.mac.tls.v1"
        var result: CFTypeRef?
        let status = SecItemCopyMatching([kSecClass: kSecClassCertificate, kSecAttrLabel: label,
            kSecReturnRef: true, kSecMatchLimit: kSecMatchLimitOne] as CFDictionary, &result)
        let certificate: SecCertificate
        if status == errSecSuccess {
            certificate = result as! SecCertificate
        } else if status == errSecItemNotFound {
            let tag = Data(label.utf8)
            var keyResult: CFTypeRef?
            let keyStatus = SecItemCopyMatching([kSecClass: kSecClassKey, kSecAttrApplicationTag: tag,
                kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom, kSecReturnRef: true] as CFDictionary, &keyResult)
            let key: SecKey
            if keyStatus == errSecSuccess { key = keyResult as! SecKey }
            else if keyStatus == errSecItemNotFound {
                var error: Unmanaged<CFError>?
                guard let generated = SecKeyCreateRandomKey([kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom,
                    kSecAttrKeySizeInBits: 256, kSecPrivateKeyAttrs: [kSecAttrIsPermanent: true,
                        kSecAttrApplicationTag: tag, kSecAttrLabel: label]] as CFDictionary, &error) else {
                    throw error!.takeRetainedValue()
                }
                key = generated
            } else { throw NSError(domain: NSOSStatusErrorDomain, code: Int(keyStatus)) }
            let bytes = try LocalCertificate.create(key: key)
            guard let created = SecCertificateCreateWithData(nil, bytes as CFData) else { throw WireError.malformed }
            let add = SecItemAdd([kSecClass: kSecClassCertificate, kSecValueRef: created, kSecAttrLabel: label] as CFDictionary, nil)
            guard add == errSecSuccess else { throw NSError(domain: NSOSStatusErrorDomain, code: Int(add)) }
            certificate = created
        } else { throw NSError(domain: NSOSStatusErrorDomain, code: Int(status)) }
        var identity: SecIdentity?
        let found = SecIdentityCreateWithCertificate(nil, certificate, &identity)
        guard found == errSecSuccess, let identity else { throw NSError(domain: NSOSStatusErrorDomain, code: Int(found)) }
        let digest = SHA256.hash(data: SecCertificateCopyData(certificate) as Data).map { String(format: "%02x", $0) }.joined()
        return (identity, digest)
    }
    static func randomSecret() throws -> String {
        var bytes = [UInt8](repeating: 0, count: 32)
        guard SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes) == errSecSuccess else { throw WireError.malformed }
        return Data(bytes).base64EncodedString()
    }
}
