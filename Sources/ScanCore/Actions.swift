import Darwin
import Foundation

public enum WakeOnLAN {
    /// Accepts "aa:bb:cc:dd:ee:ff", with ':', '-' or no separators.
    public static func bytes(of mac: String) -> [UInt8]? {
        let trimmed = mac.trimmingCharacters(in: .whitespaces)
        var parts = trimmed.split(whereSeparator: { $0 == ":" || $0 == "-" }).map(String.init)
        if parts.count == 1 && trimmed.count == 12 {
            let characters = Array(trimmed)
            parts = stride(from: 0, to: 12, by: 2).map { String(characters[$0...($0 + 1)]) }
        }
        let values = parts.compactMap { $0.count <= 2 ? UInt8($0, radix: 16) : nil }
        return parts.count == 6 && values.count == 6 ? values : nil
    }

    /// Six 0xFF bytes followed by the MAC address sixteen times.
    public static func packet(for mac: String) -> [UInt8]? {
        guard let address = bytes(of: mac) else { return nil }
        return [UInt8](repeating: 0xFF, count: 6) + Array((0..<16).map { _ in address }.joined())
    }

    /// Broadcasts the packet on every local network. Returns false if nothing could be sent.
    @discardableResult
    public static func send(to mac: String) -> Bool {
        guard let packet = packet(for: mac) else { return false }
        var sent = false
        for interface in NetworkInterface.current() {
            let mask: UInt32 = interface.prefix == 0 ? 0 : ~UInt32(0) << (32 - interface.prefix)
            var address = sockaddr_in()
            address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            address.sin_family = sa_family_t(AF_INET)
            address.sin_port = UInt16(9).bigEndian
            address.sin_addr.s_addr = (interface.address.raw | ~mask).bigEndian
            let fd = socket(AF_INET, SOCK_DGRAM, 0)
            if fd < 0 { continue }
            defer { close(fd) }
            var yes: Int32 = 1
            setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &yes, socklen_t(MemoryLayout<Int32>.size))
            let count = withUnsafePointer(to: &address) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    sendto(fd, packet, packet.count, 0, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
            if count == packet.count { sent = true }
        }
        return sent
    }
}

public struct Share: Hashable, Sendable {
    public let name: String
    public let type: String
}

/// Shared folders that a host lets a guest see. No user name or password is sent.
public enum Shares {
    public static func parse(_ output: String) -> [Share] {
        guard let regex = try? NSRegularExpression(pattern: "^(.+?)\\s+(Disk|Printer)(\\s.*)?$") else { return [] }
        var listing = false
        var result: [Share] = []
        for line in output.components(separatedBy: .newlines) {
            if line.hasPrefix("---") { listing = true; continue }
            guard listing,
                  let match = regex.firstMatch(in: line, range: NSRange(line.startIndex..., in: line)),
                  let name = Range(match.range(at: 1), in: line),
                  let type = Range(match.range(at: 2), in: line) else { continue }
            let clean = sanitize(String(line[name]))
            // Names ending in "$" are hidden administrative shares.
            if !clean.isEmpty && !clean.hasSuffix("$") {
                result.append(Share(name: clean, type: String(line[type])))
            }
        }
        return result
    }

    static func list(_ ip: IPv4) -> [Share] {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/smbutil")
        process.arguments = ["view", "-g", "-N", "//\(ip)"]
        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = FileHandle.nullDevice
        process.standardInput = FileHandle.nullDevice
        guard (try? process.run()) != nil else { return [] }
        let timeout = DispatchWorkItem { process.terminate() }
        DispatchQueue.global().asyncAfter(deadline: .now() + 6, execute: timeout)
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        timeout.cancel()
        return parse(String(decoding: data, as: UTF8.self))
    }
}

/// Shell scripts that run in a Terminal window. Everything put into them is validated here.
public enum TerminalScript {
    public enum Tool: String, CaseIterable, Sendable {
        case ping = "Ping"
        case traceroute = "Traceroute"
        case telnet = "Telnet (port 23)"
    }

    public static func tool(_ tool: Tool, _ ip: IPv4) -> String {
        let command: String
        switch tool {
        case .ping: command = "ping \(ip)"
        case .traceroute: command = "traceroute \(ip)"
        case .telnet: command = "nc \(ip) 23"  // macOS no longer ships telnet
        }
        return "#!/bin/sh\nrm -f \"$0\"\n\(command)\n"
    }

    public static func isValidUser(_ user: String) -> Bool {
        user.range(of: "^[A-Za-z_][A-Za-z0-9._-]{0,31}$", options: .regularExpression) != nil
    }

    public static func ssh(user: String, _ ip: IPv4) -> String? {
        guard isValidUser(user) else { return nil }
        return "#!/bin/sh\nrm -f \"$0\"\nssh '\(user)@\(ip)'\n"
    }

    public enum PowerAction: String, CaseIterable, Sendable {
        case shutDown = "Shut down"
        case restart = "Restart"
        case abort = "Cancel a pending shutdown"
    }

    public enum System: String, CaseIterable, Sendable {
        case windows = "Windows"
        case unix = "Linux or macOS"
    }

    /// Keeps only characters that are inert inside both local and remote quoting.
    public static func cleanMessage(_ message: String) -> String {
        String(message.filter { $0.isASCII && ($0.isLetter || $0.isNumber || " .,:?-".contains($0)) }.prefix(120))
    }

    /// Runs over SSH. The user signs in inside Terminal; the app never sees a password.
    public static func power(_ action: PowerAction, system: System, user: String, _ ip: IPv4,
                             delaySeconds: Int = 30, force: Bool = false, message: String = "") -> String? {
        guard isValidUser(user) else { return nil }
        let delay = min(max(delaySeconds, 0), 3600)
        let text = cleanMessage(message)
        let remote: String
        switch (system, action) {
        case (.windows, .abort):
            remote = "shutdown /a"
        case (.windows, _):
            var command = "shutdown \(action == .restart ? "/r" : "/s") /t \(delay)"
            if force { command += " /f" }
            if !text.isEmpty { command += " /c \"\(text)\"" }
            remote = command
        case (.unix, .abort):
            remote = "sudo shutdown -c || sudo killall shutdown"
        case (.unix, _):
            let when = delay == 0 ? "now" : "+\((delay + 59) / 60)"
            var command = "sudo shutdown \(action == .restart ? "-r" : "-h") \(when)"
            if !text.isEmpty { command += " \"\(text)\"" }
            remote = command
        }
        return """
        #!/bin/sh
        rm -f "$0"
        echo '\(action.rawValue): \(user)@\(ip)'
        echo 'Press Return to continue, or Control-C to cancel.'
        read answer || exit 1
        ssh -t '\(user)@\(ip)' '\(remote)'

        """
    }
}
