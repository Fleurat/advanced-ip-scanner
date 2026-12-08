import Darwin
import Foundation

public struct IPv4: Hashable, Comparable, Sendable, CustomStringConvertible {
    /// Address in host byte order.
    public let raw: UInt32

    public init(raw: UInt32) { self.raw = raw }

    public init?(_ text: String) {
        let parts = text.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 4 else { return nil }
        var value: UInt32 = 0
        for part in parts {
            guard !part.isEmpty, part.count <= 3, part.allSatisfy({ $0.isASCII && $0.isNumber }),
                  let octet = UInt8(part) else { return nil }
            value = value << 8 | UInt32(octet)
        }
        raw = value
    }

    public var description: String {
        "\(raw >> 24).\(raw >> 16 & 255).\(raw >> 8 & 255).\(raw & 255)"
    }

    public static func < (a: IPv4, b: IPv4) -> Bool { a.raw < b.raw }
}

public struct Subnet: Equatable, Sendable, CustomStringConvertible {
    /// Largest range we agree to scan (65 534 hosts).
    public static let minimumPrefix = 16

    public let network: IPv4
    public let prefix: Int

    public init(address: IPv4, prefix: Int) {
        let mask: UInt32 = prefix == 0 ? 0 : ~UInt32(0) << (32 - prefix)
        self.network = IPv4(raw: address.raw & mask)
        self.prefix = prefix
    }

    public enum ParseError: LocalizedError, Equatable {
        case invalid, tooLarge
        public var errorDescription: String? {
            switch self {
            case .invalid: return "Enter a subnet like 192.168.1.0/24."
            case .tooLarge: return "That range is too large. Use /\(Subnet.minimumPrefix) or smaller."
            }
        }
    }

    /// Accepts "a.b.c.d/nn", or a single address (treated as /32).
    public static func parse(_ text: String) throws -> Subnet {
        let parts = text.trimmingCharacters(in: .whitespaces)
            .split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count <= 2, let ip = IPv4(String(parts[0])) else { throw ParseError.invalid }
        var prefix = 32
        if parts.count == 2 {
            guard let p = Int(parts[1]), (0...32).contains(p) else { throw ParseError.invalid }
            prefix = p
        }
        guard prefix >= minimumPrefix else { throw ParseError.tooLarge }
        return Subnet(address: ip, prefix: prefix)
    }

    public var hosts: [IPv4] {
        let size = UInt32(1) << (32 - prefix)
        if prefix >= 31 { return (0..<size).map { IPv4(raw: network.raw + $0) } }
        return (1..<(size - 1)).map { IPv4(raw: network.raw + $0) }
    }

    public func contains(_ ip: IPv4) -> Bool {
        Subnet(address: ip, prefix: prefix).network == network
    }

    public var description: String { "\(network)/\(prefix)" }
}

public struct NetworkInterface: Hashable, Identifiable, Sendable {
    public let name: String
    public let address: IPv4
    public let prefix: Int

    public var id: String { "\(name)-\(address)" }
    public var subnet: Subnet { Subnet(address: address, prefix: prefix) }

    /// Active IPv4 broadcast interfaces (Ethernet, Wi-Fi, virtual LANs).
    public static func current() -> [NetworkInterface] {
        var head: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&head) == 0 else { return [] }
        defer { freeifaddrs(head) }
        var result: [NetworkInterface] = []
        var pointer = head
        while let item = pointer {
            defer { pointer = item.pointee.ifa_next }
            let flags = Int32(item.pointee.ifa_flags)
            guard flags & IFF_UP != 0, flags & IFF_RUNNING != 0,
                  flags & (IFF_LOOPBACK | IFF_POINTOPOINT) == 0,
                  let sa = item.pointee.ifa_addr, sa.pointee.sa_family == UInt8(AF_INET),
                  let mask = item.pointee.ifa_netmask else { continue }
            func value(_ p: UnsafeMutablePointer<sockaddr>) -> UInt32 {
                p.withMemoryRebound(to: sockaddr_in.self, capacity: 1) {
                    UInt32(bigEndian: $0.pointee.sin_addr.s_addr)
                }
            }
            let address = IPv4(raw: value(sa))
            if address.raw >> 16 == 0xA9FE { continue }  // 169.254.x.x
            result.append(NetworkInterface(
                name: String(cString: item.pointee.ifa_name),
                address: address,
                prefix: value(mask).nonzeroBitCount))
        }
        return result.sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
    }
}

public enum Ports {
    public static let quick: [UInt16] = [21, 22, 23, 80, 139, 443, 445, 3389, 5900, 8080, 62078]

    public static let common: [UInt16] = [
        21, 22, 23, 25, 53, 80, 81, 88, 111, 135, 139, 389, 443, 445, 515, 548, 554, 631, 902,
        1433, 1883, 2049, 3000, 3306, 3389, 4899, 5000, 5001, 5060, 5432, 5900, 5985, 6379, 7000,
        8000, 8006, 8008, 8080, 8081, 8291, 8443, 8888, 9000, 9090, 9100, 10000, 32400, 37777, 62078,
    ]

    /// The well-known range plus the common higher ports.
    public static let extended: [UInt16] = Array(Set((1...1024).map { UInt16($0) } + common)).sorted()
    public static let all: [UInt16] = (1...65535).map { UInt16($0) }

    /// Parses "22, 80, 8000-8100". Returns nil if anything is malformed or empty.
    public static func parse(_ text: String) -> [UInt16]? {
        var result = Set<UInt16>()
        for item in text.split(whereSeparator: { $0 == "," || $0 == " " }) {
            let ends = item.split(separator: "-", omittingEmptySubsequences: false)
            guard ends.count <= 2, let low = UInt16(ends[0]), let high = UInt16(ends[ends.count - 1]),
                  low > 0, low <= high else { return nil }
            for port in Int(low)...Int(high) { result.insert(UInt16(port)) }
        }
        return result.isEmpty ? nil : result.sorted()
    }
}

public struct Device: Identifiable, Sendable, Equatable {
    public let ip: IPv4
    public var name = ""
    public var kind = ""
    public var mac = ""
    public var openPorts: [UInt16] = []
    public var services: [UInt16: String] = [:]
    public var latencyMs: Double?
    public var repliedToPing = false
    public var isThisMac = false
    public var model = ""
    public var workgroup = ""
    public var ipv6: [String] = []
    /// Service types the device advertises over Bonjour, such as "_airplay".
    public var announced: [String] = []
    public var shares: [Share] = []

    public init(ip: IPv4) { self.ip = ip }

    public var id: IPv4 { ip }
    public var portsText: String { openPorts.map(String.init).joined(separator: ", ") }
    public var latencySortKey: Double { latencyMs ?? .greatestFiniteMagnitude }
    public var latencyText: String { latencyMs.map { String(format: "%.1f ms", $0) } ?? "" }

    /// A MAC with the "locally administered" bit set is usually randomized.
    public var hasPrivateMAC: Bool {
        guard let first = UInt8(mac.prefix(2), radix: 16) else { return false }
        return first & 0x02 != 0
    }
}

public enum Classifier {
    /// A best guess from open ports and greetings. Not authoritative.
    public static func guess(_ device: Device) -> String {
        if device.isThisMac { return "This Mac" }
        let text = device.services.values.joined(separator: " ").lowercased()
        let ports = Set(device.openPorts)
        let byText: [(String, String)] = [
            ("freestyle", "Xbox 360 (FreeStyle Dash)"), ("f3 ftpd", "Xbox 360 (FreeStyle Dash)"),
            ("proxmox", "Proxmox server"), ("synology", "Synology NAS"), ("qnap", "QNAP NAS"),
            ("routeros", "MikroTik router"), ("unifi", "UniFi device"),
            ("home assistant", "Home Assistant"), ("pi-hole", "Pi-hole"), ("openwrt", "OpenWrt router"),
        ]
        if let hit = byText.first(where: { text.contains($0.0) }) { return hit.1 }
        if ports.contains(62078) { return "iPhone / iPad" }
        if ports.contains(4899) { return "PC with Radmin Server" }
        if !ports.isDisjoint(with: [9100, 515, 631]) { return "Printer" }
        if ports.contains(32400) { return "Plex server" }
        if ports.contains(902) { return "VMware host" }
        if ports.contains(3389) || (ports.contains(135) && ports.contains(445)) { return "Windows PC" }
        if ports.contains(548) || (ports.contains(88) && ports.contains(5900)) { return "Mac" }
        if ports.contains(554) || ports.contains(37777) { return "Camera / media device" }
        if ports.contains(445) { return "File server" }
        if ports.contains(22) { return "SSH host" }
        if ports.contains(80) || ports.contains(443) { return "Web device" }
        return ""
    }
}

/// Strips control characters and trims text received from the network.
func sanitize(_ text: String, limit: Int = 90) -> String {
    let cleaned = String(String.UnicodeScalarView(text.unicodeScalars.filter {
        $0.value >= 32 && !(127...159).contains($0.value) && $0 != "\u{FFFD}"
            && $0.properties.generalCategory != .format
    }))
    return String(cleaned.trimmingCharacters(in: .whitespaces).prefix(limit))
}
