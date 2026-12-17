import CryptoKit
import DroidFlowCore
import Foundation
import Network
import Security

/// Exercises the running listener without reading an invitation or sending a phone proof.
@MainActor
final class ListenerCheck {
    private var connection: NWConnection?
    private var timeout: Task<Void, Never>?
    private var completion: ((String) -> Void)?
    private var stage = "TLS setup"

    func start(address: String, port: UInt16, fingerprint: String, serverID: String,
               report: @escaping (String) -> Void) {
        guard let url = URL(string: "wss://\(address):\(port)/v1") else { return }
        completion = report
        let tls = NWProtocolTLS.Options()
        let options = tls.securityProtocolOptions
        sec_protocol_options_set_min_tls_protocol_version(options, .TLSv12)
        sec_protocol_options_set_tls_server_name(options, "droidflow.local")
        sec_protocol_options_add_tls_application_protocol(options, "http/1.1")
        sec_protocol_options_set_verify_block(options, { [weak self] _, trust, complete in
            let result = Self.verify(sec_trust_copy_ref(trust).takeRetainedValue(), pin: fingerprint)
            DispatchQueue.main.async {
                if let result { self?.finish(result) }
                else { self?.stage = "WebSocket upgrade" }
            }
            complete(result == nil)
        }, DispatchQueue.global(qos: .userInitiated))

        let parameters = NWParameters(tls: tls)
        let ws = NWProtocolWebSocket.Options()
        ws.maximumMessageSize = 65_536
        parameters.defaultProtocolStack.applicationProtocols.insert(ws, at: 0)
        let client = NWConnection(to: .url(url), using: parameters)
        connection = client
        client.stateUpdateHandler = { [weak self] state in
            MainActor.assumeIsolated {
                guard let self, let client = self.connection else { return }
                switch state {
                case .ready:
                    self.stage = "pairing challenge"
                    client.receiveMessage { [weak self] data, context, complete, failure in
                        MainActor.assumeIsolated {
                            guard let self, self.connection != nil else { return }
                            let meta = context?.protocolMetadata(definition: NWProtocolWebSocket.definition) as? NWProtocolWebSocket.Metadata
                            let now = Int64(Date().timeIntervalSince1970 * 1000)
                            guard failure == nil, complete, meta?.opcode == .text, let data,
                                  (try? PhoneSession.validateLocalChallenge(data, serverId: serverID, now: now)) != nil
                            else { self.finish("Mac check failed while reading the pairing challenge."); return }
                            self.finish("Mac check passed. TLS, WebSocket and the pairing challenge worked locally.")
                        }
                    }
                case .failed(let error), .waiting(let error):
                    self.finish("Mac check failed during \(self.stage) (\(Self.code(error))).")
                default: break
                }
            }
        }
        timeout = Task { [weak self] in
            do { try await Task.sleep(for: .seconds(12)) } catch { return }
            guard let self else { return }
            self.finish("Mac check timed out during \(self.stage).")
        }
        client.start(queue: .main)
    }

    private nonisolated static func verify(_ trust: SecTrust, pin: String) -> String? {
        guard let certificates = SecTrustCopyCertificateChain(trust) as? [SecCertificate],
              certificates.count == 1, let leaf = certificates.first,
              SHA256.hash(data: SecCertificateCopyData(leaf) as Data).map({ String(format: "%02x", $0) }).joined() == pin
        else { return "Mac check failed. The listener certificate differs from the QR identity." }
        let policy = SecPolicyCreateSSL(true, "droidflow.local" as CFString)
        guard SecTrustSetPolicies(trust, policy) == errSecSuccess,
              SecTrustSetNetworkFetchAllowed(trust, false) == errSecSuccess,
              SecTrustSetAnchorCertificates(trust, [leaf] as CFArray) == errSecSuccess,
              SecTrustSetAnchorCertificatesOnly(trust, true) == errSecSuccess
        else { return "Mac check could not configure certificate verification." }
        var error: CFError?
        guard SecTrustEvaluateWithError(trust, &error) else {
            return "Mac certificate check failed (\(error.map { CFErrorGetCode($0) } ?? 0))."
        }
        return nil
    }

    private static func code(_ error: NWError) -> String {
        switch error {
        case .posix(let code): return "network \(code.rawValue)"
        case .tls(let code): return "TLS \(code)"
        case .dns(let code): return "DNS \(code)"
        @unknown default: return "unknown error"
        }
    }

    private func finish(_ message: String) {
        let callback = completion
        cancel()
        callback?(message)
    }

    func cancel() {
        timeout?.cancel()
        connection?.cancel()
        connection = nil
        completion = nil
    }
}
