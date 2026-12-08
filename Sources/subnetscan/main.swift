import Foundation
import ScanCore

let arguments = Array(CommandLine.arguments.dropFirst())
guard let first = arguments.first, !first.hasPrefix("-") else {
    print("usage: subnetscan <ranges, e.g. 192.168.1.0/24 or 10.0.0.1-50> [ports, e.g. 22,80,8000-8100]")
    exit(2)
}

var options: ScanOptions
do {
    options = ScanOptions(hosts: try Targets.parse(first))
} catch {
    print(error.localizedDescription)
    exit(2)
}
if arguments.count > 1 {
    guard let ports = Ports.parse(arguments[1]) else {
        print("Invalid port list.")
        exit(2)
    }
    options.ports = ports
}

let started = Date()
var devices: [IPv4: Device] = [:]
for await event in ScanEngine.scan(options) {
    switch event {
    case .device(let device): devices[device.ip] = device
    case .progress: break
    case .finished(let blocked):
        if blocked { print("The system blocked the connections. Check Local Network permission.") }
    }
}
for d in devices.values.sorted(by: { $0.ip < $1.ip }) {
    print("\(d.ip)  \(d.mac)  \(d.name)  [\(d.kind)]  ports: \(d.portsText)  \(d.latencyText)")
    if !d.shares.isEmpty { print("    shares: \(d.shares.map(\.name).joined(separator: ", "))") }
    if !d.model.isEmpty { print("    model: \(d.model)") }
    if !d.workgroup.isEmpty { print("    workgroup: \(d.workgroup)") }
    if !d.ipv6.isEmpty { print("    IPv6: \(d.ipv6.joined(separator: ", "))") }
    if !d.announced.isEmpty { print("    Bonjour: \(d.announced.joined(separator: ", "))") }
    for (port, text) in d.services.sorted(by: { $0.key < $1.key }) { print("    \(port): \(text)") }
}
print("\(devices.count) device(s) in \(String(format: "%.1f", Date().timeIntervalSince(started))) s")
