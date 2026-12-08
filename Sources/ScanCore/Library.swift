import Foundation

/// The user's own words about a device.
public struct Note: Codable, Equatable, Sendable {
    public var name = ""
    public var comment = ""
    public var url = ""
    /// Typed by hand, used for Wake-on-LAN when the scan finds no MAC address.
    public var mac = ""

    public init(name: String = "", comment: String = "", url: String = "", mac: String = "") {
        self.name = name
        self.comment = comment
        self.url = url
        self.mac = mac
    }

    // Fields added later must not make older saved files unreadable.
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        name = try c.decodeIfPresent(String.self, forKey: .name) ?? ""
        comment = try c.decodeIfPresent(String.self, forKey: .comment) ?? ""
        url = try c.decodeIfPresent(String.self, forKey: .url) ?? ""
        mac = try c.decodeIfPresent(String.self, forKey: .mac) ?? ""
    }

    public var isEmpty: Bool { name.isEmpty && comment.isEmpty && url.isEmpty && mac.isEmpty }
}

/// A device seen in an earlier scan.
public struct Known: Codable, Equatable, Sendable {
    public var ip: String
    public var mac: String
    public var name: String
    public var kind: String
    public var lastSeen: Date
}

public struct Favorite: Codable, Equatable, Sendable {
    public var ip: String
    public var mac: String
    public var name: String

    public init(ip: String, mac: String = "", name: String = "") {
        self.ip = ip
        self.mac = mac
        self.name = name
    }
}

/// Notes, history and favorites, saved between launches.
public struct Library: Codable, Equatable, Sendable {
    /// Keyed by MAC address when known, otherwise by IP address.
    public private(set) var notes: [String: Note] = [:]
    /// Keyed by IP address.
    public private(set) var known: [String: Known] = [:]
    /// Keyed by IP address.
    public private(set) var favorites: [String: Favorite] = [:]

    public init() {}

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        notes = try c.decodeIfPresent([String: Note].self, forKey: .notes) ?? [:]
        known = try c.decodeIfPresent([String: Known].self, forKey: .known) ?? [:]
        favorites = try c.decodeIfPresent([String: Favorite].self, forKey: .favorites) ?? [:]
    }

    public func note(for device: Device) -> Note {
        if !device.mac.isEmpty, let note = notes[device.mac] { return note }
        return notes[device.ip.description] ?? Note()
    }

    public mutating func setNote(_ note: Note, for device: Device) {
        if !device.mac.isEmpty { notes[device.ip.description] = nil }
        let key = device.mac.isEmpty ? device.ip.description : device.mac
        notes[key] = note.isEmpty ? nil : note
    }

    public mutating func remember(_ devices: [Device], at date: Date) {
        for d in devices {
            let key = d.ip.description
            // Do not lose a MAC learned earlier just because this scan found none.
            let mac = d.mac.isEmpty ? (known[key]?.mac ?? "") : d.mac
            known[key] = Known(ip: key, mac: mac, name: d.name, kind: d.kind, lastSeen: date)
        }
    }

    /// Devices seen before at one of the scanned addresses that are not in `found`.
    public func missing(from found: Set<IPv4>, among scanned: Set<IPv4>) -> [(IPv4, Known)] {
        known.values.compactMap { item -> (IPv4, Known)? in
            guard let ip = IPv4(item.ip), scanned.contains(ip), !found.contains(ip) else { return nil }
            return (ip, item)
        }.sorted { $0.0 < $1.0 }
    }

    public mutating func forget(_ ip: IPv4) {
        known[ip.description] = nil
    }

    public mutating func addFavorite(_ favorite: Favorite) {
        guard IPv4(favorite.ip) != nil else { return }
        favorites[favorite.ip] = favorite
    }

    public mutating func removeFavorite(_ ip: IPv4) {
        favorites[ip.description] = nil
    }
}

/// Search box syntax: words must all match, "quoted phrases" stay together, -word excludes.
public struct SearchQuery: Equatable {
    public private(set) var include: [String] = []
    public private(set) var exclude: [String] = []

    public init(_ text: String) {
        var current = ""
        var quoted = false
        var negated = false
        func flush() {
            if !current.isEmpty {
                if negated { exclude.append(current) } else { include.append(current) }
            }
            current = ""
            negated = false
        }
        for character in text {
            if character == "\"" {
                if quoted { flush() }
                quoted.toggle()
            } else if character == " " && !quoted {
                flush()
            } else if character == "-" && !quoted && current.isEmpty && !negated {
                negated = true
            } else {
                current.append(character)
            }
        }
        flush()
    }

    public func matches(_ fields: [String]) -> Bool {
        func contains(_ term: String) -> Bool { fields.contains { $0.localizedCaseInsensitiveContains(term) } }
        return include.allSatisfy(contains) && !exclude.contains(where: contains)
    }
}

/// Maker names from the IEEE registry file (oui.csv), which the user supplies.
public struct Vendors: Sendable {
    private var table: [String: String] = [:]

    public init() {}

    public init(csv: String) {
        var row: [String] = []
        var field = ""
        var quoted = false
        func endRow() {
            row.append(field)
            // Registry, Assignment, Organization Name, Organization Address
            if row.count >= 3, row[1].count >= 6, row[1].allSatisfy(\.isHexDigit) {
                table[row[1].uppercased()] = sanitize(row[2], limit: 60)
            }
            row = []
            field = ""
        }
        for scalar in csv.unicodeScalars {
            if scalar == "\"" {
                quoted.toggle()
            } else if scalar == "," && !quoted {
                row.append(field)
                field = ""
            } else if (scalar == "\n" || scalar == "\r") && !quoted {
                if !row.isEmpty || !field.isEmpty { endRow() }
            } else {
                field.unicodeScalars.append(scalar)
            }
        }
        if !row.isEmpty || !field.isEmpty { endRow() }
    }

    public var count: Int { table.count }

    public func name(for mac: String) -> String {
        let hex = mac.replacingOccurrences(of: ":", with: "").uppercased()
        // Smaller blocks (36 and 28 bit) take priority over the 24-bit ones.
        for length in [9, 7, 6] where hex.count >= length {
            if let name = table[String(hex.prefix(length))] { return name }
        }
        return ""
    }
}

public struct ExportRow {
    public var device: Device
    public var note: Note
    public var vendor: String
    public var status: String
    public var lastSeen: String

    public init(device: Device, note: Note = Note(), vendor: String = "", status: String = "", lastSeen: String = "") {
        self.device = device
        self.note = note
        self.vendor = vendor
        self.status = status
        self.lastSeen = lastSeen
    }

    static let headings = ["Status", "IP", "Name", "My name", "Type", "Model", "Workgroup", "MAC", "Maker",
                           "IPv6", "Open ports", "Shared folders", "Latency", "Last seen", "Comment", "URL", "Details"]
    static let tags = ["status", "ip", "name", "myName", "type", "model", "workgroup", "mac", "maker",
                       "ipv6", "ports", "shares", "latency", "lastSeen", "comment", "url", "details"]

    var values: [String] {
        let d = device
        let details = d.services.sorted { $0.key < $1.key }.map { "\($0.key): \($0.value)" }.joined(separator: " / ")
        return [status, d.ip.description, d.name, note.name, d.kind, d.model, d.workgroup,
                d.mac.isEmpty ? note.mac : d.mac, vendor, d.ipv6.joined(separator: " "), d.portsText,
                d.shares.map(\.name).joined(separator: ", "), d.latencyText, lastSeen, note.comment, note.url, details]
    }
}

public enum CSV {
    public static func export(_ rows: [ExportRow], separator: String = ",") -> String {
        var lines = [ExportRow.headings.joined(separator: separator)]
        for row in rows {
            lines.append(row.values.map(cell).joined(separator: separator))
        }
        return lines.joined(separator: "\r\n") + "\r\n"
    }

    /// Names and banners come from other devices, so neutralise spreadsheet formulas.
    static func cell(_ value: String) -> String {
        var v = value
        if let first = v.first, "=+-@\t\r".contains(first) { v = "'" + v }
        return "\"" + v.replacingOccurrences(of: "\"", with: "\"\"") + "\""
    }
}

/// Escapes text for XML and HTML, and drops characters XML cannot hold.
func escapeMarkup(_ text: String) -> String {
    var result = ""
    for scalar in text.unicodeScalars {
        switch scalar {
        case "&": result += "&amp;"
        case "<": result += "&lt;"
        case ">": result += "&gt;"
        case "\"": result += "&quot;"
        case "'": result += "&#39;"
        case "\n", "\t": result.unicodeScalars.append(scalar)
        default:
            if scalar.value >= 32 && scalar.value != 0xFFFE && scalar.value != 0xFFFF {
                result.unicodeScalars.append(scalar)
            }
        }
    }
    return result
}

public enum HTMLExport {
    public static func export(_ rows: [ExportRow]) -> String {
        func line(_ cells: [String], _ tag: String) -> String {
            "<tr>" + cells.map { "<\(tag)>\(escapeMarkup($0))</\(tag)>" }.joined() + "</tr>"
        }
        return """
        <!DOCTYPE html>
        <html><head><meta charset="utf-8"><title>Scan results</title>
        <style>body{font:13px -apple-system,sans-serif}table{border-collapse:collapse}
        td,th{border:1px solid #ccc;padding:4px 8px;text-align:left;vertical-align:top}</style></head>
        <body><table>
        \(line(ExportRow.headings, "th"))
        \(rows.map { line($0.values, "td") }.joined(separator: "\n"))
        </table></body></html>

        """
    }
}

public enum XMLList {
    public static func export(_ rows: [ExportRow]) -> String {
        let devices = rows.map { row in
            "  <device>\n" + zip(ExportRow.tags, row.values)
                .map { "    <\($0)>\(escapeMarkup($1))</\($0)>\n" }.joined() + "  </device>"
        }.joined(separator: "\n")
        return "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<devices>\n\(devices)\n</devices>\n"
    }

    /// Reads a list this app saved, as favorites.
    public static func favorites(from data: Data) -> [Favorite] {
        final class Reader: NSObject, XMLParserDelegate {
            var result: [Favorite] = []
            var fields: [String: String] = [:]
            var text = ""
            func parser(_ parser: XMLParser, didStartElement element: String, namespaceURI: String?,
                        qualifiedName: String?, attributes: [String: String] = [:]) {
                text = ""
                if element == "device" { fields = [:] }
            }
            func parser(_ parser: XMLParser, foundCharacters string: String) { text += string }
            func parser(_ parser: XMLParser, didEndElement element: String, namespaceURI: String?,
                        qualifiedName: String?) {
                if element == "device" {
                    let ip = fields["ip"] ?? ""
                    if IPv4(ip) != nil {
                        let name = fields["myName"].flatMap { $0.isEmpty ? nil : $0 } ?? fields["name"] ?? ""
                        result.append(Favorite(ip: ip, mac: sanitize(fields["mac"] ?? "", limit: 17),
                                               name: sanitize(name)))
                    }
                } else {
                    fields[element] = text
                }
            }
        }
        let reader = Reader()
        let parser = XMLParser(data: data)
        parser.shouldResolveExternalEntities = false
        parser.delegate = reader
        return parser.parse() ? reader.result : []
    }
}
