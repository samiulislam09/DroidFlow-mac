import Foundation
import Security

/// X.509 encoding only. Key generation and ECDSA operations use Security.framework.
public enum LocalCertificate {
    private static func der(_ tag: UInt8, _ bytes: Data) -> Data {
        let length: [UInt8]
        if bytes.count < 128 { length = [UInt8(bytes.count)] }
        else if bytes.count < 256 { length = [0x81, UInt8(bytes.count)] }
        else { length = [0x82, UInt8(bytes.count >> 8), UInt8(bytes.count & 255)] }
        return Data([tag] + length) + bytes
    }
    private static func seq(_ values: Data...) -> Data { der(0x30, values.reduce(Data(), +)) }
    private static func oid(_ bytes: [UInt8]) -> Data { der(6, Data(bytes)) }
    public static func create(key: SecKey, now: Date = Date()) throws -> Data {
        var error: Unmanaged<CFError>?
        guard let publicKey = SecKeyCopyPublicKey(key),
              let raw = SecKeyCopyExternalRepresentation(publicKey, &error) as Data? else {
            throw error?.takeRetainedValue() ?? NSError(domain: "Certificate", code: 1)
        }
        let algorithm = seq(oid([0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 2]))
        let name = seq(der(0x31, seq(oid([0x55, 4, 3]), der(0x0c, Data("DroidFlow Local Identity".utf8)))))
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX"); formatter.timeZone = TimeZone(secondsFromGMT: 0)
        func time(_ date: Date) -> Data {
            let utc = date.timeIntervalSince1970 < 2524608000 // RFC 5280 section 4.1.2.5
            formatter.dateFormat = utc ? "yyMMddHHmmss'Z'" : "yyyyMMddHHmmss'Z'"
            return der(utc ? 0x17 : 0x18, Data(formatter.string(from: date).utf8))
        }
        let validity = seq(time(now.addingTimeInterval(-3600)), time(now.addingTimeInterval(5 * 365 * 86400)))
        let spki = seq(seq(oid([0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1]),
                           oid([0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7])), der(3, Data([0]) + raw))
        let basicConstraints = seq(oid([0x55, 0x1d, 0x13]), der(1, Data([0xff])), der(4, seq()))
        let keyUsage = seq(oid([0x55, 0x1d, 0x0f]), der(1, Data([0xff])), der(4, der(3, Data([7, 0x80]))))
        let serverAuth = seq(oid([0x55, 0x1d, 0x25]), der(4, seq(oid([0x2b, 6, 1, 5, 5, 7, 3, 1]))))
        // OkHttp resolves this name only through a per-connection LAN address mapping.
        let san = seq(oid([0x55, 0x1d, 0x11]), der(4, seq(der(0x82, Data("droidflow.local".utf8)))))
        var serial = [UInt8](repeating: 0, count: 16)
        guard SecRandomCopyBytes(kSecRandomDefault, serial.count, &serial) == errSecSuccess else { throw WireError.malformed }
        serial[0] = (serial[0] & 0x7f) | 1
        let tbs = seq(der(0xa0, der(2, Data([2]))), der(2, Data(serial)), algorithm, name, validity, name, spki,
                      der(0xa3, seq(basicConstraints, keyUsage, serverAuth, san)))
        guard let signature = SecKeyCreateSignature(key, .ecdsaSignatureMessageX962SHA256, tbs as CFData, &error) as Data? else {
            throw error?.takeRetainedValue() ?? NSError(domain: "Certificate", code: 2)
        }
        return seq(tbs, algorithm, der(3, Data([0]) + signature))
    }
}
