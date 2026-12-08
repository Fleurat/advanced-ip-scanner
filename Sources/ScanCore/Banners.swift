import Foundation
import Network

/// Reads the greeting or web page title of an open port. Never sends credentials.
enum Banners {
    private static let greetingPorts: Set<UInt16> = [21, 22, 23, 25]
    private static let httpPorts: Set<UInt16> = [80, 81, 3000, 5000, 8000, 8008, 8080, 8081, 8888, 9000, 9090, 10000, 32400]
    private static let httpsPorts: Set<UInt16> = [443, 5001, 8006, 8443]

    static func read(_ ip: IPv4, port: UInt16) -> String? {
        if greetingPorts.contains(port) {
            guard let data = fetch(ip, port: port, tls: false, request: nil) else { return nil }
            let line = String(decoding: data, as: UTF8.self)
                .split(whereSeparator: \.isNewline).first.map(String.init) ?? ""
            let clean = sanitize(line)
            return clean.isEmpty ? nil : clean
        }
        let tls = httpsPorts.contains(port)
        guard tls || httpPorts.contains(port) else { return nil }
        let request = "GET / HTTP/1.0\r\nHost: \(ip)\r\nUser-Agent: SubnetScanner\r\n\r\n"
        guard let data = fetch(ip, port: port, tls: tls, request: Data(request.utf8)) else { return nil }
        return summarize(String(decoding: data, as: UTF8.self))
    }

    static func summarize(_ response: String) -> String? {
        func capture(_ pattern: String) -> String? {
            guard let regex = try? NSRegularExpression(pattern: pattern, options: [.caseInsensitive]),
                  let match = regex.firstMatch(in: response, range: NSRange(response.startIndex..., in: response)),
                  let range = Range(match.range(at: 1), in: response) else { return nil }
            let value = sanitize(response[range].split(whereSeparator: \.isNewline).joined(separator: " "), limit: 60)
            return value.isEmpty ? nil : value
        }
        let parts = [
            capture("<title[^>]*>([^<]{1,200})</title>"),
            capture("[\\r\\n]server:[ \\t]*([^\\r\\n]{1,200})"),
        ].compactMap { $0 }
        if !parts.isEmpty { return parts.joined(separator: " · ") }
        return capture("^(HTTP/[^\\r\\n]{1,60})")
    }

    private final class Box: @unchecked Sendable {
        private let lock = NSLock()
        private var data = Data()
        func append(_ more: Data) -> Int { lock.lock(); defer { lock.unlock() }; data.append(more); return data.count }
        var value: Data { lock.lock(); defer { lock.unlock() }; return data }
    }

    private static func fetch(_ ip: IPv4, port: UInt16, tls: Bool, request: Data?) -> Data? {
        let queue = DispatchQueue(label: "banner")
        var tlsOptions: NWProtocolTLS.Options?
        if tls {
            let options = NWProtocolTLS.Options()
            // LAN devices use self-signed certificates. We only read the public page title.
            sec_protocol_options_set_verify_block(options.securityProtocolOptions, { _, _, done in done(true) }, queue)
            tlsOptions = options
        }
        let parameters = NWParameters(tls: tlsOptions, tcp: NWProtocolTCP.Options())
        parameters.preferNoProxies = true
        let connection = NWConnection(host: NWEndpoint.Host(ip.description),
                                      port: NWEndpoint.Port(rawValue: port)!, using: parameters)
        let done = DispatchSemaphore(value: 0)
        let box = Box()

        @Sendable func receive() {
            connection.receive(minimumIncompleteLength: 1, maximumLength: 4096) { data, _, finished, error in
                let total = data.map(box.append) ?? 0
                // A greeting is one packet; a web page may need several.
                if finished || error != nil || request == nil || total >= 32_768 { done.signal() } else { receive() }
            }
        }

        connection.stateUpdateHandler = { state in
            switch state {
            case .ready:
                if let request { connection.send(content: request, completion: .contentProcessed { _ in }) }
                receive()
            case .failed, .waiting:
                done.signal()
            default:
                break
            }
        }
        connection.start(queue: queue)
        _ = done.wait(timeout: .now() + 2.5)
        connection.cancel()
        let data = box.value
        return data.isEmpty ? nil : data
    }
}
