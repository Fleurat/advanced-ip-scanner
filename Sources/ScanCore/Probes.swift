import Darwin
import Foundation

func now() -> Double { Double(DispatchTime.now().uptimeNanoseconds) / 1_000_000 }

private func withAddress<T>(_ ip: IPv4, _ port: UInt16, _ body: (UnsafePointer<sockaddr>, socklen_t) -> T) -> T {
    var address = sockaddr_in()
    address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    address.sin_family = sa_family_t(AF_INET)
    address.sin_port = port.bigEndian
    address.sin_addr.s_addr = ip.raw.bigEndian
    return withUnsafePointer(to: &address) {
        $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            body($0, socklen_t(MemoryLayout<sockaddr_in>.size))
        }
    }
}

struct PortResult {
    var open: [UInt16] = []
    /// Milliseconds until the host first answered (accepted or refused).
    var firstReply: Double?
    var attempts = 0
    /// Connections the system rejected at once with "no route" or "not permitted".
    var blocked = 0
}

/// Connects to many ports at once with non-blocking sockets and a single poll loop.
func probePorts(_ ip: IPv4, ports: [UInt16], timeoutMs: Int, isCancelled: () -> Bool) -> PortResult {
    var result = PortResult()
    var index = 0
    while index < ports.count && !isCancelled() {
        let batch = ports[index..<min(index + 128, ports.count)]
        index += batch.count
        var fds: [pollfd] = []
        var portFor: [UInt16] = []
        let start = now()

        func record(_ port: UInt16, _ error: Int32) {
            if error == 0 { result.open.append(port) }
            if error == 0 || error == ECONNREFUSED, result.firstReply == nil {
                result.firstReply = now() - start
            }
        }

        for port in batch {
            let fd = socket(AF_INET, SOCK_STREAM, 0)
            if fd < 0 { continue }
            result.attempts += 1
            _ = fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) | O_NONBLOCK)
            let rc = withAddress(ip, port) { connect(fd, $0, $1) }
            if rc != 0 && errno == EINPROGRESS {
                fds.append(pollfd(fd: fd, events: Int16(POLLOUT), revents: 0))
                portFor.append(port)
            } else {
                let error = rc == 0 ? 0 : errno
                if error == EHOSTUNREACH || error == EPERM || error == ENETUNREACH { result.blocked += 1 }
                record(port, error)
                close(fd)
            }
        }

        var pending = fds.count
        let deadline = start + Double(timeoutMs)
        while pending > 0 && now() < deadline && !isCancelled() {
            let ready = poll(&fds, nfds_t(fds.count), Int32(max(1, min(100, deadline - now()))))
            if ready <= 0 { continue }
            for i in fds.indices where fds[i].fd >= 0 && fds[i].revents != 0 {
                var error: Int32 = 0
                var length = socklen_t(MemoryLayout<Int32>.size)
                getsockopt(fds[i].fd, SOL_SOCKET, SO_ERROR, &error, &length)
                record(portFor[i], error)
                close(fds[i].fd)
                fds[i].fd = -1  // poll ignores negative descriptors
                pending -= 1
            }
        }
        for item in fds where item.fd >= 0 { close(item.fd) }
    }
    result.open.sort()
    return result
}

/// Sends one datagram and waits for a reply that `accept` recognises.
private func exchange(_ fd: Int32, _ packet: [UInt8], timeoutMs: Int, accept: ([UInt8]) -> Bool) -> [UInt8]? {
    guard packet.withUnsafeBytes({ send(fd, $0.baseAddress, $0.count, 0) }) == packet.count else { return nil }
    let deadline = now() + Double(timeoutMs)
    var buffer = [UInt8](repeating: 0, count: 9000)
    while now() < deadline {
        var item = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
        if poll(&item, 1, Int32(max(1, deadline - now()))) <= 0 { continue }
        let count = recv(fd, &buffer, buffer.count, 0)
        if count < 0 { return nil }
        let reply = Array(buffer[0..<count])
        if accept(reply) { return reply }
    }
    return nil
}

func udpRequest(_ ip: IPv4, port: UInt16, packet: [UInt8], timeoutMs: Int) -> [UInt8]? {
    let fd = socket(AF_INET, SOCK_DGRAM, 0)
    if fd < 0 { return nil }
    defer { close(fd) }
    guard withAddress(ip, port, { connect(fd, $0, $1) }) == 0 else { return nil }
    return exchange(fd, packet, timeoutMs: timeoutMs) {
        $0.count > 12 && $0[0] == packet[0] && $0[1] == packet[1]
    }
}

/// ICMP echo over an unprivileged datagram socket. Returns the round trip in milliseconds.
func ping(_ ip: IPv4, timeoutMs: Int, attempts: Int = 2) -> Double? {
    let fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP)
    if fd < 0 { return nil }
    defer { close(fd) }
    guard withAddress(ip, 0, { connect(fd, $0, $1) }) == 0 else { return nil }
    let identifier = UInt16.random(in: 1...UInt16.max)
    for sequence in 1...attempts {
        var packet: [UInt8] = [8, 0, 0, 0, UInt8(identifier >> 8), UInt8(identifier & 255), 0, UInt8(sequence)]
        packet += Array("subnetsc".utf8)
        var sum: UInt32 = 0
        for i in stride(from: 0, to: packet.count, by: 2) {
            sum += UInt32(packet[i]) << 8 | UInt32(packet[i + 1])
        }
        while sum > 0xFFFF { sum = (sum & 0xFFFF) + (sum >> 16) }
        let checksum = ~UInt16(sum)
        packet[2] = UInt8(checksum >> 8)
        packet[3] = UInt8(checksum & 255)

        let start = now()
        let reply = exchange(fd, packet, timeoutMs: timeoutMs) { data in
            // macOS delivers the IP header in front of the ICMP message.
            guard let first = data.first else { return false }
            let offset = Int(first & 0x0F) * 4
            return data.count >= offset + 8 && data[offset] == 0
                && data[offset + 4] == packet[4] && data[offset + 5] == packet[5]
        }
        if reply != nil { return now() - start }
    }
    return nil
}

public enum ARP {
    /// Parses `arp -an` output into address -> MAC.
    public static func parse(_ output: String) -> [IPv4: String] {
        var table: [IPv4: String] = [:]
        for line in output.split(separator: "\n") {
            let words = line.split(separator: " ")
            guard words.count > 3, words[2] == "at",
                  let ip = IPv4(words[1].trimmingCharacters(in: CharacterSet(charactersIn: "()"))) else { continue }
            let bytes = words[3].split(separator: ":").compactMap { UInt8($0, radix: 16) }
            // Skip "(incomplete)", broadcast and multicast entries.
            guard bytes.count == 6, bytes[0] & 1 == 0 else { continue }
            table[ip] = bytes.map { String(format: "%02x", $0) }.joined(separator: ":")
        }
        return table
    }

    /// Parses the routing-socket records returned for the ARP table.
    /// Each is a 92-byte header, a sockaddr_in and a sockaddr_dl.
    static func parse(routeMessages data: [UInt8]) -> [IPv4: String] {
        let headerSize = 92
        var table: [IPv4: String] = [:]
        var offset = 0
        while offset + 2 <= data.count {
            let length = Int(data[offset]) | Int(data[offset + 1]) << 8
            guard length > 0, offset + length <= data.count else { break }
            let end = offset + length
            let address = offset + headerSize
            offset = end
            guard address + 8 <= end, data[address + 1] == UInt8(AF_INET) else { continue }
            let size = Int(data[address])
            let link = address + (size > 0 ? 1 + ((size - 1) | 3) : 4)
            guard link + 8 <= end, data[link + 1] == UInt8(AF_LINK) else { continue }
            let mac = link + 8 + Int(data[link + 5])
            guard data[link + 6] == 6, mac + 6 <= end, data[mac] & 1 == 0 else { continue }
            let ip = data[(address + 4)..<(address + 8)].reduce(UInt32(0)) { $0 << 8 | UInt32($1) }
            let bytes = data[mac..<(mac + 6)]
            if bytes.allSatisfy({ $0 == 0 }) { continue }
            table[IPv4(raw: ip)] = bytes.map { String(format: "%02x", $0) }.joined(separator: ":")
        }
        return table
    }

    /// Reads the table inside this process, so macOS applies this app's own permission.
    /// The result is empty when macOS does not share it.
    static func read() -> [IPv4: String] {
        // CTL_NET, PF_ROUTE, protocol, AF_INET, NET_RT_FLAGS, RTF_LLINFO
        var mib: [Int32] = [CTL_NET, PF_ROUTE, 0, AF_INET, 2, 0x400]
        var size = 0
        guard sysctl(&mib, 6, nil, &size, nil, 0) == 0, size > 0 else { return [:] }
        size += 4096  // the table can grow between the two calls
        var buffer = [UInt8](repeating: 0, count: size)
        guard sysctl(&mib, 6, &buffer, &size, nil, 0) == 0 else { return [:] }
        return parse(routeMessages: Array(buffer.prefix(size)))
    }
}
