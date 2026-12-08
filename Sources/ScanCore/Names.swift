import Darwin
import Foundation

/// Just enough DNS to ask a single device about itself over multicast DNS.
enum DNS {
    static let ptr = 12, txt = 16, aaaa = 28

    enum Value: Equatable {
        case ptr([String])
        case txt([String])
        case aaaa(String)
    }

    struct Record: Equatable {
        let name: [String]
        let value: Value
    }

    static func query(_ labels: [String], type: Int, id: UInt16) -> [UInt8] {
        var packet: [UInt8] = [UInt8(id >> 8), UInt8(id & 255), 0, 0, 0, 1, 0, 0, 0, 0, 0, 0]
        for label in labels {
            let bytes = Array(label.utf8.prefix(63))
            packet.append(UInt8(bytes.count))
            packet += bytes
        }
        packet += [0, 0, UInt8(type), 0, 1]
        return packet
    }

    static func reverseLabels(_ ip: IPv4) -> [String] {
        ip.description.split(separator: ".").reversed().map(String.init) + ["in-addr", "arpa"]
    }

    /// Reads a possibly compressed name; returns its labels and the offset after it.
    private static func readName(_ data: [UInt8], at start: Int) -> ([String], Int)? {
        var labels: [String] = []
        var offset = start
        var end: Int?
        var jumps = 0
        while offset < data.count {
            let length = Int(data[offset])
            if length == 0 { return (labels, end ?? offset + 1) }
            if length & 0xC0 == 0xC0 {
                guard offset + 1 < data.count, jumps < 10 else { return nil }
                end = end ?? offset + 2
                offset = (length & 0x3F) << 8 | Int(data[offset + 1])
                jumps += 1
            } else {
                guard offset + 1 + length <= data.count, labels.count < 32 else { return nil }
                labels.append(String(decoding: data[(offset + 1)..<(offset + 1 + length)], as: UTF8.self))
                offset += 1 + length
            }
        }
        return nil
    }

    /// Records from every section. Stops quietly at the first malformed one.
    static func records(_ data: [UInt8]) -> [Record] {
        guard data.count > 12 else { return [] }
        func word(_ at: Int) -> Int { Int(data[at]) << 8 | Int(data[at + 1]) }
        var offset = 12
        for _ in 0..<word(4) {
            guard let (_, next) = readName(data, at: offset) else { return [] }
            offset = next + 4
        }
        var result: [Record] = []
        for _ in 0..<(word(6) + word(8) + word(10)) {
            guard let (name, next) = readName(data, at: offset), next + 10 <= data.count else { break }
            let type = word(next)
            let length = word(next + 8)
            let start = next + 10
            guard start + length <= data.count else { break }
            if type == ptr, let (target, _) = readName(data, at: start) {
                result.append(Record(name: name, value: .ptr(target)))
            } else if type == txt {
                var strings: [String] = []
                var i = start
                while i < start + length {
                    let n = Int(data[i])
                    guard i + 1 + n <= start + length else { break }
                    strings.append(String(decoding: data[(i + 1)..<(i + 1 + n)], as: UTF8.self))
                    i += 1 + n
                }
                result.append(Record(name: name, value: .txt(strings)))
            } else if type == aaaa && length == 16 {
                var address = in6_addr()
                withUnsafeMutableBytes(of: &address) { $0.copyBytes(from: data[start..<(start + 16)]) }
                var text = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
                if inet_ntop(AF_INET6, &address, &text, socklen_t(text.count)) != nil {
                    result.append(Record(name: name, value: .aaaa(String(cString: text))))
                }
            }
            offset = start + length
        }
        return result
    }
}

/// What a device announces about itself over multicast DNS (Bonjour).
struct Announcement {
    var hostName = ""
    var model = ""
    var services: [String] = []
    var ipv6: [String] = []
}

enum MDNS {
    private static let modelKeys = ["model", "md", "am", "ty", "product", "usb_MDL"]

    static func inspect(_ ip: IPv4, isCancelled: () -> Bool = { false }) -> Announcement {
        var result = Announcement()
        var host: [String] = []
        func ask(_ labels: [String], _ type: Int) -> [DNS.Record] {
            if isCancelled() { return [] }
            let packet = DNS.query(labels, type: type, id: UInt16.random(in: 0...UInt16.max))
            guard let reply = udpRequest(ip, port: 5353, packet: packet, timeoutMs: 600) else { return [] }
            let records = DNS.records(reply)
            for record in records {
                if case .aaaa(let address) = record.value, !result.ipv6.contains(address) {
                    result.ipv6.append(address)
                }
            }
            return records
        }

        for record in ask(DNS.reverseLabels(ip), DNS.ptr) {
            if case .ptr(let target) = record.value, host.isEmpty { host = target }
        }
        result.hostName = sanitize(host.joined(separator: "."))

        var types: [[String]] = []
        for record in ask(["_services", "_dns-sd", "_udp", "local"], DNS.ptr) {
            if case .ptr(let type) = record.value, !types.contains(type) { types.append(type) }
        }
        result.services = types.compactMap { $0.first.map { sanitize($0, limit: 40) } }.sorted()
        if host.isEmpty && types.isEmpty { return result }

        for type in types.prefix(10) where result.model.isEmpty {
            let records = ask(type, DNS.ptr)
            result.model = model(in: records)
            guard result.model.isEmpty else { break }
            for record in records {
                guard case .ptr(let instance) = record.value, let first = instance.first else { continue }
                result.model = model(in: ask(instance, DNS.txt))
                // Apple devices describe their hardware under a companion name.
                if result.model.isEmpty {
                    result.model = model(in: ask([first, "_device-info", "_tcp", "local"], DNS.txt))
                }
                break
            }
        }
        if !host.isEmpty { _ = ask(host, DNS.aaaa) }
        return result
    }

    static func model(in records: [DNS.Record]) -> String {
        for key in modelKeys {
            for record in records {
                guard case .txt(let strings) = record.value else { continue }
                for string in strings where string.lowercased().hasPrefix(key.lowercased() + "=") {
                    let value = sanitize(String(string.dropFirst(key.count + 1)), limit: 60)
                    // Chromecast reuses "md" as a list of numbers on some services.
                    if value.contains(where: \.isLetter) { return value }
                }
            }
        }
        return ""
    }
}

struct NetBIOSInfo: Equatable {
    var name = ""
    var workgroup = ""
    var mac = ""
}

/// The NetBIOS status request that Windows and Samba hosts answer (SMB names).
enum NetBIOS {
    static func query(id: UInt16) -> [UInt8] {
        var packet: [UInt8] = [UInt8(id >> 8), UInt8(id & 255), 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 32]
        packet += Array(("CK" + String(repeating: "A", count: 30)).utf8)  // encoded "*"
        packet += [0, 0, 0x21, 0, 1]
        return packet
    }

    static func lookup(_ ip: IPv4) -> NetBIOSInfo? {
        let packet = query(id: UInt16.random(in: 0...UInt16.max))
        return udpRequest(ip, port: 137, packet: packet, timeoutMs: 600).flatMap(parse)
    }

    static func parse(_ data: [UInt8]) -> NetBIOSInfo? {
        // header(12) name(34) type, class, ttl, length(10) count(1) entries(18 each) unit id(6)
        let countAt = 56
        guard data.count > countAt else { return nil }
        let count = Int(data[countAt])
        var info = NetBIOSInfo()
        for i in 0..<count {
            let start = countAt + 1 + i * 18
            guard start + 18 <= data.count else { return nil }
            guard data[start + 15] == 0 else { continue }
            let name = sanitize(String(decoding: data[start..<(start + 15)], as: UTF8.self))
            if data[start + 16] & 0x80 != 0 {
                if info.workgroup.isEmpty { info.workgroup = name }
            } else if info.name.isEmpty {
                info.name = name
            }
        }
        let macAt = countAt + 1 + count * 18
        if macAt + 6 <= data.count {
            let bytes = data[macAt..<(macAt + 6)]
            if bytes.contains(where: { $0 != 0 }) {  // Samba reports all zeros
                info.mac = bytes.map { String(format: "%02x", $0) }.joined(separator: ":")
            }
        }
        return info.name.isEmpty && info.workgroup.isEmpty ? nil : info
    }
}

enum Names {
    /// The name from the system resolver (DNS).
    static func reverseDNS(_ ip: IPv4) -> String {
        var address = sockaddr_in()
        address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_addr.s_addr = ip.raw.bigEndian
        var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
        let rc = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                getnameinfo($0, socklen_t(MemoryLayout<sockaddr_in>.size),
                            &host, socklen_t(host.count), nil, 0, NI_NAMEREQD)
            }
        }
        return rc == 0 ? sanitize(String(cString: host)) : ""
    }
}

/// Details about the Mac running the scan, read locally.
enum ThisMac {
    static var model: String {
        var size = 0
        sysctlbyname("hw.model", nil, &size, nil, 0)
        var value = [CChar](repeating: 0, count: max(1, size))
        sysctlbyname("hw.model", &value, &size, nil, 0)
        return String(cString: value)
    }

    /// IPv6 addresses of the interface that holds the given IPv4 address.
    static func ipv6(besides ip: IPv4) -> [String] {
        guard let name = NetworkInterface.current().first(where: { $0.address == ip })?.name else { return [] }
        var head: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&head) == 0 else { return [] }
        defer { freeifaddrs(head) }
        var result: [String] = []
        var pointer = head
        while let item = pointer {
            defer { pointer = item.pointee.ifa_next }
            guard String(cString: item.pointee.ifa_name) == name, let sa = item.pointee.ifa_addr,
                  sa.pointee.sa_family == UInt8(AF_INET6) else { continue }
            var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            guard getnameinfo(sa, socklen_t(sa.pointee.sa_len), &host, socklen_t(host.count),
                              nil, 0, NI_NUMERICHOST) == 0 else { continue }
            let text = String(cString: host)
            result.append(String(text.split(separator: "%").first ?? ""))
        }
        return result
    }
}
