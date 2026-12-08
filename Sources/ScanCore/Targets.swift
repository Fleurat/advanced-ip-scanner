import Foundation

/// Parses what the user types: "10.0.0.0/24, 192.168.1.1-100, 192.168.2.5-192.168.2.20, 10.1.1.1".
public enum Targets {
    public static let limit = 65_536

    public static func parse(_ text: String) throws -> [IPv4] {
        // Allow spaces around the dash of a range.
        let joined = text.replacingOccurrences(of: "\\s*[-–]\\s*", with: "-", options: .regularExpression)
        let items = joined.split(whereSeparator: { $0 == "," || $0 == ";" || $0.isWhitespace }).map(String.init)
        guard !items.isEmpty else { throw Subnet.ParseError.invalid }

        var result = Set<IPv4>()
        for item in items {
            if item.contains("-") {
                let ends = item.split(separator: "-", omittingEmptySubsequences: false).map(String.init)
                guard ends.count == 2, let low = IPv4(ends[0]) else { throw Subnet.ParseError.invalid }
                let high: IPv4
                if let full = IPv4(ends[1]) {
                    high = full
                } else if let last = UInt8(ends[1]) {
                    high = IPv4(raw: low.raw & 0xFFFF_FF00 | UInt32(last))
                } else {
                    throw Subnet.ParseError.invalid
                }
                guard low <= high else { throw Subnet.ParseError.invalid }
                guard high.raw - low.raw < UInt32(limit) else { throw Subnet.ParseError.tooLarge }
                for value in low.raw...high.raw { result.insert(IPv4(raw: value)) }
            } else {
                result.formUnion(try Subnet.parse(item).hosts)
            }
            guard result.count <= limit else { throw Subnet.ParseError.tooLarge }
        }
        return result.sorted()
    }
}
