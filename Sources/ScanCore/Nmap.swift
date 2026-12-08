import Foundation

// MARK: - Command line

public enum NmapCommand {
    public static let searchPaths = ["/opt/homebrew/bin/nmap", "/usr/local/bin/nmap", "/usr/bin/nmap"]

    public static var installed: String? {
        searchPaths.first { FileManager.default.isExecutableFile(atPath: $0) }
    }

    /// Splits a command line into arguments, honouring quotes. No shell is involved.
    public static func tokenize(_ line: String) -> [String]? {
        var result: [String] = []
        var current = ""
        var started = false
        var quote: Character?
        for character in line {
            if let open = quote {
                if character == open { quote = nil } else { current.append(character) }
            } else if character == "\"" || character == "'" {
                quote = character
                started = true
            } else if character.isWhitespace {
                if started { result.append(current) }
                current = ""
                started = false
            } else {
                current.append(character)
                started = true
            }
        }
        if quote != nil { return nil }
        if started { result.append(current) }
        return result
    }

    public enum Problem: LocalizedError, Equatable {
        case quotes, notNmap, outputOption, empty
        public var errorDescription: String? {
            switch self {
            case .quotes: return "A quotation mark is not closed."
            case .notNmap: return "The command must start with nmap."
            case .outputOption: return "Leave out -oX and -oA. Use Save to keep the XML."
            case .empty: return "Enter a target or options after nmap."
            }
        }
    }

    /// The arguments after "nmap".
    public static func arguments(from line: String) throws -> [String] {
        guard let tokens = tokenize(line) else { throw Problem.quotes }
        guard tokens.first == "nmap" else { throw Problem.notNmap }
        let arguments = Array(tokens.dropFirst())
        guard !arguments.isEmpty else { throw Problem.empty }
        if arguments.contains(where: { $0.hasPrefix("-oX") || $0.hasPrefix("-oA") }) { throw Problem.outputOption }
        return arguments
    }

    /// Options that need raw packets, which only an administrator may send.
    public static func needsRoot(_ arguments: [String]) -> Bool {
        arguments.contains { argument in
            if ["-O", "-f", "-D", "-S", "--traceroute", "--spoof-mac", "--send-eth", "--mtu"].contains(argument) {
                return true
            }
            if ["-PE", "-PP", "-PM", "-PU", "-PY", "-PO"].contains(where: argument.hasPrefix) { return true }
            return argument.hasPrefix("-s") && argument.dropFirst(2).contains { "SUAWMNFXOYZI".contains($0) }
        }
    }

    public static func shellQuote(_ text: String) -> String {
        "'" + text.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    public static func display(_ arguments: [String]) -> String {
        (["nmap"] + arguments.map { argument in
            argument.contains(where: { $0.isWhitespace || $0 == "\"" })
                ? shellQuote(argument) : argument
        }).joined(separator: " ")
    }

    /// A Terminal script. With `administrator`, sudo asks for the password there.
    /// `status` receives nmap's exit code when it ends.
    public static func terminalScript(nmap: String, arguments: [String], xml: String, text: String, status: String,
                                      administrator: Bool) -> String {
        let command = ([nmap] + arguments + ["-oX", xml, "-oN", text]).map(shellQuote).joined(separator: " ")
        return """
        #!/bin/sh
        rm -f "$0"
        echo '\(administrator ? "This Nmap scan needs administrator rights:" : "Running:")'
        echo \(shellQuote(display(arguments)))
        echo
        trap 'echo 130 > \(shellQuote(status).replacingOccurrences(of: "'", with: "'\\''")); exit 130' INT HUP TERM
        \(administrator ? "sudo " : "")\(command)
        echo $? > \(shellQuote(status))
        echo
        echo 'Finished. The results are in the app. You can close this window.'

        """
    }
}

// MARK: - Profiles

public struct NmapProfile: Codable, Hashable, Identifiable, Sendable {
    public var name: String
    public var arguments: [String]
    public var id: String { name }

    public init(name: String, arguments: [String]) {
        self.name = name
        self.arguments = arguments
    }

    /// The same choices Zenmap offers out of the box.
    public static let builtIn: [NmapProfile] = [
        .init(name: "Intense scan", arguments: ["-T4", "-A", "-v"]),
        .init(name: "Intense scan plus UDP", arguments: ["-sS", "-sU", "-T4", "-A", "-v"]),
        .init(name: "Intense scan, all TCP ports", arguments: ["-p", "1-65535", "-T4", "-A", "-v"]),
        .init(name: "Intense scan, no ping", arguments: ["-T4", "-A", "-v", "-Pn"]),
        .init(name: "Ping scan", arguments: ["-sn"]),
        .init(name: "Quick scan", arguments: ["-T4", "-F"]),
        .init(name: "Quick scan plus", arguments: ["-sV", "-T4", "-O", "-F", "--version-light"]),
        .init(name: "Quick traceroute", arguments: ["-sn", "--traceroute"]),
        .init(name: "Regular scan", arguments: []),
        .init(name: "Slow comprehensive scan", arguments: [
            "-sS", "-sU", "-T4", "-A", "-v", "-PE", "-PP", "-PS80,443", "-PA3389", "-PU40125", "-PY",
            "-g", "53", "--script", "default or (discovery and safe)",
        ]),
    ]
}

/// The tick boxes of the profile editor.
public struct NmapOptions: Equatable, Sendable {
    public static let switches: [(flag: String, title: String)] = [
        ("-sS", "TCP SYN scan"), ("-sT", "TCP connect scan"), ("-sU", "UDP scan"), ("-sV", "Service versions"),
        ("-O", "Operating system detection"), ("-sC", "Default scripts"), ("-A", "Aggressive (all of the above)"),
        ("--traceroute", "Traceroute"), ("-sn", "No port scan"), ("-Pn", "Do not ping first"),
        ("-F", "Fast (fewer ports)"), ("-n", "No DNS lookups"), ("-6", "IPv6"), ("-v", "Verbose"),
    ]

    public var flags: Set<String> = []
    /// 0 to 5, or nil for Nmap's default.
    public var timing: Int?
    public var ports = ""
    public var scripts = ""
    public var extra = ""

    public init() {}

    public var arguments: [String] {
        var result = Self.switches.map(\.flag).filter(flags.contains)
        if let timing { result.append("-T\(timing)") }
        if !ports.trimmingCharacters(in: .whitespaces).isEmpty {
            result += ["-p", ports.replacingOccurrences(of: " ", with: "")]
        }
        if !scripts.trimmingCharacters(in: .whitespaces).isEmpty { result += ["--script", scripts] }
        return result + (NmapCommand.tokenize(extra) ?? [])
    }
}

// MARK: - Results

public struct NmapScript: Hashable, Sendable {
    public var id: String
    public var output: String
}

public struct NmapPort: Hashable, Sendable, Identifiable {
    public var number: Int
    public var transport: String
    public var state = ""
    public var reason = ""
    public var service = ""
    public var product = ""
    public var version = ""
    public var extra = ""
    public var scripts: [NmapScript] = []

    public var id: String { "\(transport)/\(number)" }
    public var versionText: String {
        [product, version, extra.isEmpty ? "" : "(\(extra))"].filter { !$0.isEmpty }.joined(separator: " ")
    }
}

public struct NmapHop: Hashable, Sendable {
    public var ttl: Int
    public var address: String
    public var name: String
    public var rtt: String
}

public struct NmapHost: Hashable, Sendable, Identifiable {
    public var state = ""
    public var address = ""
    public var ipv6 = ""
    public var mac = ""
    public var vendor = ""
    public var hostnames: [String] = []
    public var ports: [NmapPort] = []
    /// Best guesses first, as "name (accuracy%)".
    public var osMatches: [String] = []
    public var uptimeSeconds: Int?
    public var distance: Int?
    public var hops: [NmapHop] = []
    public var scripts: [NmapScript] = []

    public var id: String { address.isEmpty ? ipv6 : address }
    public var openPorts: [NmapPort] { ports.filter { $0.state == "open" } }
    public var title: String { hostnames.first.map { "\($0) (\(id))" } ?? id }
}

public struct NmapRun: Sendable {
    public var command = ""
    public var started: Date?
    public var summary = ""
    public var finished = false
    public var hosts: [NmapHost] = []

    /// The command as the user typed it, without the program path and our output files.
    public var shortCommand: String {
        var text = command.components(separatedBy: " -oX ").first ?? command
        for path in NmapCommand.searchPaths where text.hasPrefix(path) {
            text = "nmap" + text.dropFirst(path.count)
        }
        return text
    }

    /// Reads Nmap's XML output. Returns nil if it is not an Nmap file.
    public static func parse(_ data: Data) -> NmapRun? {
        let reader = Reader()
        let parser = XMLParser(data: data)
        parser.shouldResolveExternalEntities = false
        parser.delegate = reader
        let complete = parser.parse()
        guard reader.isNmap else { return nil }
        if !complete { reader.run.finished = false }
        return reader.run
    }

    private final class Reader: NSObject, XMLParserDelegate {
        var run = NmapRun()
        var isNmap = false
        private var host: NmapHost?
        private var port: NmapPort?

        func parser(_ parser: XMLParser, didStartElement element: String, namespaceURI: String?,
                    qualifiedName: String?, attributes a: [String: String] = [:]) {
            func text(_ key: String, _ limit: Int = 200) -> String { sanitize(a[key] ?? "", limit: limit) }
            // Script output keeps its line breaks.
            func block(_ key: String) -> String {
                (a[key] ?? "").components(separatedBy: "\n").map { sanitize($0, limit: 400) }
                    .prefix(200).joined(separator: "\n").trimmingCharacters(in: .newlines)
            }
            switch element {
            case "nmaprun":
                isNmap = true
                run.command = text("args", 1000)
                run.started = a["start"].flatMap(TimeInterval.init).map(Date.init(timeIntervalSince1970:))
            case "host": host = NmapHost()
            case "status": host?.state = text("state")
            case "address":
                switch a["addrtype"] {
                case "ipv4": host?.address = text("addr")
                case "ipv6": host?.ipv6 = text("addr")
                case "mac":
                    host?.mac = text("addr").lowercased()
                    host?.vendor = text("vendor")
                default: break
                }
            case "hostname":
                let name = text("name")
                if !name.isEmpty && host?.hostnames.contains(name) == false { host?.hostnames.append(name) }
            case "port":
                port = NmapPort(number: Int(a["portid"] ?? "") ?? 0, transport: text("protocol"))
            case "state":
                port?.state = text("state")
                port?.reason = text("reason")
            case "service":
                port?.service = text("name")
                port?.product = text("product")
                port?.version = text("version")
                port?.extra = text("extrainfo")
            case "script":
                let script = NmapScript(id: text("id"), output: block("output"))
                if port != nil { port?.scripts.append(script) } else { host?.scripts.append(script) }
            case "osmatch": host?.osMatches.append("\(text("name")) (\(text("accuracy"))%)")
            case "uptime": host?.uptimeSeconds = a["seconds"].flatMap(Int.init)
            case "distance": host?.distance = a["value"].flatMap(Int.init)
            case "hop":
                host?.hops.append(NmapHop(ttl: Int(a["ttl"] ?? "") ?? 0, address: text("ipaddr"),
                                          name: text("host"), rtt: text("rtt")))
            case "finished":
                run.summary = text("summary", 400)
                run.finished = true
            default: break
            }
        }

        func parser(_ parser: XMLParser, didEndElement element: String, namespaceURI: String?,
                    qualifiedName: String?) {
            if element == "port", let finished = port {
                host?.ports.append(finished)
                port = nil
            } else if element == "host", let finished = host {
                if !finished.id.isEmpty { run.hosts.append(finished) }
                host = nil
            }
        }
    }
}

// MARK: - Compare

public enum NmapDiff {
    /// Lines starting with "+" appeared, "-" disappeared and "~" changed.
    public static func compare(_ old: NmapRun, _ new: NmapRun) -> [String] {
        func up(_ run: NmapRun) -> [String: NmapHost] {
            Dictionary(run.hosts.filter { $0.state == "up" }.map { ($0.id, $0) }, uniquingKeysWith: { a, _ in a })
        }
        let before = up(old), after = up(new)
        var lines: [String] = []
        let all = Set(before.keys).union(after.keys).sorted { $0.localizedStandardCompare($1) == .orderedAscending }
        for id in all {
            switch (before[id], after[id]) {
            case (nil, let host?):
                lines.append("+ host \(host.title)")
                lines += host.openPorts.map { "+    \($0.id) \($0.service) \($0.versionText)" }
            case (let host?, nil):
                lines.append("- host \(host.title)")
            case (let a?, let b?):
                var changes: [String] = []
                let oldPorts = Dictionary(a.ports.map { ($0.id, $0) }, uniquingKeysWith: { x, _ in x })
                let newPorts = Dictionary(b.ports.map { ($0.id, $0) }, uniquingKeysWith: { x, _ in x })
                for key in Set(oldPorts.keys).union(newPorts.keys).sorted(by: { $0.localizedStandardCompare($1) == .orderedAscending }) {
                    let x = oldPorts[key], y = newPorts[key]
                    if x?.state != "open" && y?.state == "open" {
                        changes.append("+    \(key) open \(y?.service ?? "") \(y?.versionText ?? "")")
                    } else if x?.state == "open" && y?.state != "open" {
                        changes.append("-    \(key) no longer open (\(y?.state ?? "not reported"))")
                    } else if let x, let y, x.state == "open",
                              x.service != y.service || x.product != y.product || x.version != y.version {
                        changes.append("~    \(key) \(x.service) \(x.versionText) → \(y.service) \(y.versionText)")
                    }
                }
                if let x = a.osMatches.first, let y = b.osMatches.first, x != y {
                    changes.append("~    OS \(x) → \(y)")
                }
                if !changes.isEmpty { lines.append("~ host \(b.title)"); lines += changes }
            default:
                break
            }
        }
        return lines
    }
}

// MARK: - Topology

public struct TopologyNode: Identifiable, Sendable {
    public let id: String
    public var label: String
    public var parent: String?
    public var depth: Int
    /// Position around the centre, in radians.
    public var angle: Double
    /// nil for routers seen only on the way to a host.
    public var openPorts: Int?
}

public enum Topology {
    public static let root = "localhost"

    /// Builds a tree from the traceroute hops and spreads it around the centre.
    public static func layout(_ hosts: [NmapHost]) -> [TopologyNode] {
        var nodes: [String: TopologyNode] = [
            root: TopologyNode(id: root, label: "This Mac", parent: nil, depth: 0, angle: 0, openPorts: nil)
        ]
        var children: [String: [String]] = [:]
        func add(_ id: String, _ label: String, under parent: String) {
            guard nodes[id] == nil, let above = nodes[parent] else { return }
            nodes[id] = TopologyNode(id: id, label: label, parent: parent, depth: above.depth + 1, angle: 0)
            children[parent, default: []].append(id)
        }
        let live = hosts.filter { $0.state == "up" }
        // Routers first, so a router that was also scanned sits on its real path.
        for host in live {
            var parent = root
            for hop in host.hops.sorted(by: { $0.ttl < $1.ttl }) where !hop.address.isEmpty && hop.address != host.id {
                add(hop.address, hop.address, under: parent)
                parent = hop.address
            }
            add(host.id, host.hostnames.first ?? host.id, under: parent)
        }
        for host in live {
            nodes[host.id]?.openPorts = host.openPorts.count
            nodes[host.id]?.label = host.hostnames.first ?? host.id
        }

        func leaves(_ id: String) -> Int {
            let below = children[id] ?? []
            return below.isEmpty ? 1 : below.reduce(0) { $0 + leaves($1) }
        }
        func spread(_ id: String, from start: Double, to end: Double) {
            nodes[id]?.angle = (start + end) / 2
            var position = start
            let total = Double(leaves(id))
            for child in children[id] ?? [] {
                let width = (end - start) * Double(leaves(child)) / total
                spread(child, from: position, to: position + width)
                position += width
            }
        }
        spread(root, from: 0, to: 2 * .pi)
        return nodes.values.sorted { ($0.depth, $0.angle) < ($1.depth, $1.angle) }
    }
}
