import AppKit
import Combine
import DroidFlowCore
import Network
import Security

@MainActor
private final class Client {
    let connection: NWConnection
    let created = Date()
    var session: PhoneSession?
    var writes = 0
    let localCheck: Bool
    init(_ connection: NWConnection, localCheck: Bool) {
        self.connection = connection
        self.localCheck = localCheck
    }
}

@MainActor
final class LinkModel: ObservableObject {
    @Published private(set) var trusted = [PhoneIdentity]()
    @Published private(set) var pending: PhoneIdentity?
    @Published private(set) var invitation: PairingCode?
    @Published private(set) var device: DeviceInfo?
    @Published private(set) var updated: Date?
    @Published private(set) var status = "Sharing is off"
    @Published private(set) var pairingStatus: String?
    @Published private(set) var checkStatus: String?
    private var check: ListenerCheck?
    private var boundAddress: String?
    @Published private(set) var multipleCopies = false
    @Published private(set) var port: UInt16?
    @Published private(set) var enabled = false
    @Published private(set) var address: String?
    @Published var error: String?
    private var pathMonitor: NWPathMonitor?
    private var listener: NWListener?
    private var serverId = ""
    private var fingerprint = ""
    private var clients = [ObjectIdentifier: Client]()
    private var active: Client?
    private var approving: Client?
    private var timer: Task<Void, Never>?
    private var attempts = [Date]()
    private var retry = 0
    private var restart: Task<Void, Never>?
    private var asleep = false
    private var now: Int64 { Int64(Date().timeIntervalSince1970 * 1000) }

    init() {
        let center = NSWorkspace.shared.notificationCenter
        if let identifier = Bundle.main.bundleIdentifier {
            let pid = ProcessInfo.processInfo.processIdentifier
            NSWorkspace.shared.publisher(for: \.runningApplications)
                .map { apps in apps.contains { $0.bundleIdentifier == identifier && $0.processIdentifier != pid } }
                .removeDuplicates()
                .receive(on: DispatchQueue.main)
                .sink { [weak self] duplicate in self?.multipleCopies = duplicate }
                .store(in: &observers)
        }
        center.publisher(for: NSWorkspace.willSleepNotification).sink { [weak self] _ in
            self?.asleep = true
            self?.shutdown()
        }.store(in: &observers)
        center.publisher(for: NSWorkspace.didWakeNotification).sink { [weak self] _ in
            self?.asleep = false
            if self?.enabled == true { self?.start() }
        }.store(in: &observers)
        do { try loadTrust() } catch { self.error = "Unlock the login keychain to read trusted phones." }
    }
    private var observers = Set<AnyCancellable>()

    private func loadTrust() throws {
        let stored = try Vault.read("phones.v1")
        trusted = try stored.map { try JSONDecoder().decode([PhoneIdentity].self, from: $0) } ?? []
    }

    func start() {
        guard listener == nil, !asleep else { return }
        error = nil
        do {
            refreshAddress()
            guard let address, let ip = IPv4Address(address) else {
                enabled = true
                recover()
                return
            }
            boundAddress = address
            try loadTrust()
            if let stored = try Vault.read("server.v1") {
                serverId = String(decoding: stored, as: UTF8.self)
                guard UUID(uuidString: serverId) != nil else { throw WireError.malformed }
            } else {
                serverId = UUID().uuidString.lowercased()
                try Vault.write(Data(serverId.utf8), account: "server.v1")
            }
            let (identity, pin) = try Vault.identity()
            fingerprint = pin
            guard let local = sec_identity_create(identity) else { throw WireError.malformed }
            let tls = NWProtocolTLS.Options()
            sec_protocol_options_set_local_identity(tls.securityProtocolOptions, local)
            sec_protocol_options_set_min_tls_protocol_version(tls.securityProtocolOptions, .TLSv12)
            sec_protocol_options_add_tls_application_protocol(tls.securityProtocolOptions, "http/1.1")
            let parameters = NWParameters(tls: tls)
            // Invitations and Android discovery both use private IPv4 addresses.
            (parameters.defaultProtocolStack.internetProtocol as? NWProtocolIP.Options)?.version = .v4
            // Pin the listener to the address in the QR, even on multihomed Macs.
            parameters.requiredLocalEndpoint = .hostPort(host: .ipv4(ip), port: .any)
            let webSocket = NWProtocolWebSocket.Options()
            webSocket.maximumMessageSize = 65536
            webSocket.autoReplyPing = true
            webSocket.setClientRequestHandler(.global(qos: .userInitiated)) { _, headers in
                let browser = headers.contains { $0.name.lowercased() == "origin" }
                return NWProtocolWebSocket.Response(status: browser ? .reject : .accept, subprotocol: nil)
            }
            parameters.defaultProtocolStack.applicationProtocols.insert(webSocket, at: 0)
            let server = try NWListener(using: parameters)
            server.service = .init(name: "DroidFlow-" + serverId, type: "_droidflow._tcp")
            server.stateUpdateHandler = { [weak self, weak server] state in
                MainActor.assumeIsolated {
                    guard let self, let server, self.listener === server else { return }
                    switch state {
                    case .ready:
                        self.port = server.port?.rawValue
                        self.retry = 0
                        self.refreshAddress()
                        guard self.address == self.boundAddress else { self.recover(); return }
                        self.status = "Waiting for a phone"
                        self.checkListener()
                    case .failed, .waiting: self.recover()
                    default: break
                    }
                }
            }
            server.newConnectionHandler = { [weak self, weak server] connection in
                MainActor.assumeIsolated {
                    guard let self, let server, self.listener === server else { connection.cancel(); return }
                    self.accept(connection)
                }
            }
            listener = server
            enabled = true
            status = "Starting local sharing…"
            let monitor = NWPathMonitor()
            pathMonitor = monitor
            monitor.pathUpdateHandler = { [weak self, weak monitor] _ in
                MainActor.assumeIsolated {
                    guard let self, let monitor, self.pathMonitor === monitor else { return }
                    self.refreshAddress()
                    if self.address != self.boundAddress { self.recover() }
                }
            }
            monitor.start(queue: .main)
            server.start(queue: .main)
            timer = Task { [weak self] in
                while !Task.isCancelled {
                    do { try await Task.sleep(for: .seconds(2)) } catch { return }
                    self?.tick()
                }
            }
        } catch Vault.IdentityError.keyUnavailable {
            stop()
            error = "Keychain could not sign with the Mac’s TLS key. Unlock the login keychain and start sharing again."
        } catch Vault.IdentityError.mismatchedCertificate {
            stop()
            error = "The Mac’s TLS certificate does not match its signing key. Sharing stopped."
        } catch {
            stop()
            self.error = "Couldn’t start secure sharing. Check Keychain access and Local Network permission."
        }
    }

    private func recover() {
        shutdown()
        guard enabled, !asleep else { return }
        status = "Network unavailable · retrying"
        let seconds = ReconnectPolicy.delay(attempt: retry, jitter: .random(in: 0...1))
        retry += 1
        restart = Task { [weak self] in
            do { try await Task.sleep(for: .seconds(seconds)) } catch { return }
            self?.start()
        }
    }

    private func shutdown() {
        check?.cancel()
        check = nil
        checkStatus = nil
        boundAddress = nil
        restart?.cancel()
        timer?.cancel()
        pathMonitor?.cancel()
        pathMonitor = nil
        listener?.cancel()
        listener = nil
        port = nil
        invitation = nil
        pairingStatus = nil
        for client in clients.values { close(client) }
        status = "Sharing is off"
    }

    func stop() {
        enabled = false
        shutdown()
    }

    private func checkListener() {
        guard let port, let address, check == nil else { return }
        let probe = ListenerCheck()
        check = probe
        checkStatus = "Checking this Mac’s secure listener…"
        probe.start(address: address, port: port, fingerprint: fingerprint, serverID: serverId) { [weak self] message in
            guard let self else { return }
            for client in self.clients.values where client.localCheck { self.close(client) }
            self.checkStatus = message
            self.check = nil
        }
    }

    func invite() {
        refreshAddress()
        guard address == boundAddress else { recover(); return }
        guard let port, let address, pending == nil else {
            error = "Connect the Mac to a private IPv4 network to pair."
            return
        }
        do {
            invitation = try PairingCode(serverId: serverId, host: address, port: port,
                certificateSHA256: fingerprint, secret: Vault.randomSecret(), expiresAt: now + 120_000)
            error = nil
            pairingStatus = "Waiting for Android. After scanning, tap Trust and pair on the phone."
        } catch { self.error = "Couldn’t generate a pairing code." }
    }

    func cancelInvitation() {
        invitation = nil
        pairingStatus = nil
    }

    func decide(_ approved: Bool) {
        guard let client = approving, let session = client.session else { return }
        approving = nil
        pending = nil
        guard approved else { pairingStatus = nil; close(client); return }
        do {
            let event = try session.approve(now: now) { phone in
                let phones = trusted.filter { $0.id != phone.id && $0.publicKey != phone.publicKey } + [phone]
                try save(phones)
            }
            try apply(event, client)
        } catch {
            close(client)
            self.error = "Pairing expired or the keychain could not save this phone."
        }
    }

    private func save(_ phones: [PhoneIdentity]) throws {
        try Vault.write(JSONEncoder().encode(phones), account: "phones.v1")
        trusted = phones
    }

    func forget(_ phone: PhoneIdentity) {
        invitation = nil
        if let approving { close(approving) }
        for client in clients.values where client.session?.peer?.id == phone.id { close(client) }
        do { try save(trusted.filter { $0.id != phone.id }) }
        catch {
            stop()
            self.error = "Sharing stopped. Unlock Keychain and retry removing the phone."
        }
    }

    private func accept(_ connection: NWConnection) {
        guard case let .hostPort(.ipv4(remote), _) = connection.endpoint,
              Self.privateAddress(remote) || remote.isLoopback else { connection.cancel(); return }
        let localCheck = remote.isLoopback || remote.rawValue == boundAddress.flatMap({ IPv4Address($0)?.rawValue })
        if localCheck && (check == nil || clients.values.contains(where: { $0.localCheck })) {
            connection.cancel()
            return
        }
        attempts.removeAll { Date().timeIntervalSince($0) >= 60 }
        guard clients.count < 6, attempts.count < 24 else {
            if invitation != nil { pairingStatus = "Too many connections. Wait a minute and generate a new code." }
            connection.cancel()
            return
        }
        attempts.append(Date())
        let client = Client(connection, localCheck: localCheck)
        clients[ObjectIdentifier(client)] = client
        if !localCheck, invitation != nil { pairingStatus = "Connection received. Opening a secure WebSocket…" }
        connection.stateUpdateHandler = { [weak self, weak client] state in
            MainActor.assumeIsolated {
                guard let self, let client else { return }
                switch state {
                case .ready:
                    guard client.session == nil else { return }
                    do {
                        client.session = try PhoneSession(serverId: self.serverId, now: self.now)
                        try self.flush(client)
                        if !client.localCheck, self.invitation != nil { self.pairingStatus = "Secure WebSocket open. Waiting for the phone’s proof…" }
                        self.read(client)
                    } catch { self.fail(client, error) }
                case .failed(let failure): self.fail(client, failure)
                case .waiting:
                    if !client.localCheck, self.invitation != nil { self.pairingStatus = "Connection received. Waiting for the network…" }
                case .cancelled: self.close(client)
                default: break
                }
            }
        }
        connection.start(queue: .main)
    }

    private static func privateAddress(_ ip: IPv4Address) -> Bool {
        let bytes = ip.rawValue
        return bytes[0] == 10 || (bytes[0] == 172 && (16...31).contains(bytes[1])) ||
            (bytes[0] == 192 && bytes[1] == 168)
    }

    private func read(_ client: Client) {
        client.connection.receiveMessage { [weak self, weak client] data, context, complete, error in
            MainActor.assumeIsolated {
                guard let self, let client, let session = client.session else { return }
                // The check uses the real challenge path but can never submit a proof.
                if client.localCheck { self.close(client); return }
                let metadata = context?.protocolMetadata(definition: NWProtocolWebSocket.definition) as? NWProtocolWebSocket.Metadata
                if let error { self.fail(client, error); return }
                guard complete, let data, metadata?.opcode == .text else {
                    self.fail(client, WireError.malformed)
                    return
                }
                do {
                    let time = self.now
                    var code = self.invitation
                    let event = try session.receive(data, now: time, trusted: self.trusted, invitation: &code)
                    if self.invitation != nil && code == nil { self.invitation = nil }
                    try self.apply(event, client)
                    self.read(client)
                } catch { self.fail(client, error) }
            }
        }
    }

    private func apply(_ event: PhoneSession.Event, _ client: Client) throws {
        switch event {
        case .approve(let phone):
            pairingStatus = nil
            approving = client
            pending = phone
        case .connected(let phone):
            if let active { close(active) }
            active = client
            status = "Connected to " + phone.name
        case .snapshot(let snapshot):
            guard active === client else { throw WireError.unauthorized }
            device = snapshot
            updated = Date()
        case .idle: break
        }
        try flush(client)
    }

    private func flush(_ client: Client) throws {
        for frame in client.session?.drain() ?? [] {
            guard client.writes < 16 else { throw WireError.rateLimited }
            client.writes += 1
            let metadata = NWProtocolWebSocket.Metadata(opcode: .text)
            let context = NWConnection.ContentContext(identifier: frame.id, metadata: [metadata])
            client.connection.send(content: try JSONEncoder().encode(frame), contentContext: context,
                isComplete: true, completion: .contentProcessed { [weak self, weak client] failure in
                    MainActor.assumeIsolated {
                        guard let client else { return }
                        client.writes -= 1
                        if let failure { self?.fail(client, failure) }
                    }
                })
        }
    }

    private func tick() {
        if let invitation, now >= invitation.expiresAt {
            self.invitation = nil
            pairingStatus = "Pairing code expired. Generate a new code."
        }
        for client in clients.values {
            do {
                if let session = client.session {
                    try session.tick(now: now)
                    try flush(client)
                } else if Date().timeIntervalSince(client.created) > 15 { fail(client, WireError.expired) }
            } catch { fail(client, error) }
        }
    }

    private func fail(_ client: Client, _ failure: Error) {
        guard clients[ObjectIdentifier(client)] === client else { return }
        if !client.localCheck && (invitation != nil || client === approving) {
            let stage = client === approving ? "Approval" : client.session == nil ? "Secure WebSocket setup" : "Phone verification"
            switch failure {
            case NWError.tls(let code):
                let detail = SecCopyErrorMessageString(code, nil) as String? ?? "Secure handshake failed."
                pairingStatus = "TLS error \(code). \(detail)"
            case NWError.posix(let code): pairingStatus = "\(stage) interrupted (network error \(code.rawValue))."
            case WireError.expired: pairingStatus = "\(stage) timed out. Check both clocks and try a fresh code."
            case WireError.unauthorized: pairingStatus = "Phone proof rejected. Scan a fresh code and check both clocks."
            case WireError.version: pairingStatus = "Protocol mismatch. Update both apps."
            default: pairingStatus = "\(stage) failed. Check the status on Android."
            }
        }
        close(client)
    }

    private func close(_ client: Client) {
        clients.removeValue(forKey: ObjectIdentifier(client))
        client.session = nil
        client.connection.cancel()
        if client === approving { approving = nil; pending = nil }
        if client === active {
            active = nil
            device = nil
            updated = nil
            status = "Waiting for a phone"
        }
    }

    private func refreshAddress() {
        address = nil
        var first: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&first) == 0, let first else { return }
        defer { freeifaddrs(first) }
        for item in sequence(first: first, next: { $0.pointee.ifa_next }) {
            guard (item.pointee.ifa_flags & UInt32(IFF_UP | IFF_RUNNING)) == UInt32(IFF_UP | IFF_RUNNING),
                  String(cString: item.pointee.ifa_name).hasPrefix("en"),
                  let addr = item.pointee.ifa_addr, addr.pointee.sa_family == AF_INET else { continue }
            var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            if getnameinfo(addr, socklen_t(addr.pointee.sa_len), &host, socklen_t(host.count), nil, 0, NI_NUMERICHOST) == 0 {
                let ip = String(cString: host)
                if ip.hasPrefix("10.") || ip.hasPrefix("192.168.") ||
                    ip.range(of: #"^172\.(1[6-9]|2[0-9]|3[01])\."#, options: .regularExpression) != nil {
                    address = ip
                    return
                }
            }
        }
    }
}
