import AppKit
import ScanCore
import UniformTypeIdentifiers

enum PortPreset: String, CaseIterable, Identifiable {
    case quick = "Quick"
    case common = "Common"
    case extended = "1–1024 + common"
    case all = "All 65535"
    case custom = "Custom"
    var id: String { rawValue }
}

enum Speed: String, CaseIterable, Identifiable {
    case gentle = "Gentle"
    case normal = "Normal"
    case fast = "Fast"
    var id: String { rawValue }
}

enum ListTab: String, CaseIterable, Identifiable {
    case results = "Results"
    case favorites = "Favorites"
    var id: String { rawValue }
}

enum ExportFormat: String, CaseIterable, Identifiable {
    case csv = "CSV (comma)"
    case semicolon = "CSV (semicolon)"
    case tsv = "Tab separated"
    case psv = "Pipe separated"
    case html = "HTML"
    case xml = "XML"
    var id: String { rawValue }

    var fileExtension: String {
        switch self {
        case .csv, .semicolon: return "csv"
        case .tsv: return "tsv"
        case .psv: return "psv"
        case .html: return "html"
        case .xml: return "xml"
        }
    }

    func text(_ rows: [ExportRow]) -> String {
        switch self {
        case .csv: return CSV.export(rows)
        case .semicolon: return CSV.export(rows, separator: ";")
        case .tsv: return CSV.export(rows, separator: "\t")
        case .psv: return CSV.export(rows, separator: "|")
        case .html: return HTMLExport.export(rows)
        case .xml: return XMLList.export(rows)
        }
    }
}

enum Presence: Int, Comparable {
    case online, silent, offline, unknown
    static func < (a: Presence, b: Presence) -> Bool { a.rawValue < b.rawValue }

    var label: String {
        switch self {
        case .online: return "Answers ping"
        case .silent: return "Present, ignores ping"
        case .offline: return "Not found in the last scan"
        case .unknown: return "Not scanned yet"
        }
    }

    var isPresent: Bool { self == .online || self == .silent }
}

/// One line of the table: what the network said, plus what we remember.
struct Row: Identifiable {
    var device: Device
    var note: Note
    var vendor: String
    var presence: Presence
    var lastSeen: Date?
    /// From the scan, else typed by the user, else remembered.
    var mac: String
    var isFavorite: Bool

    var id: IPv4 { device.ip }
    var ip: IPv4 { device.ip }
    var displayName: String { note.name.isEmpty ? device.name : note.name }
    var typeText: String { device.kind }
    var modelText: String { device.model }
    var ipv6Text: String { device.ipv6.joined(separator: ", ") }
    var portsText: String { device.portsText }
    var sharesText: String { device.shares.map(\.name).joined(separator: ", ") }
    var latencyKey: Double { device.latencySortKey }
    var comment: String { note.comment }
    var lastSeenKey: Date { lastSeen ?? .distantPast }
    var lastSeenText: String { lastSeen?.formatted(date: .abbreviated, time: .shortened) ?? "" }

    var searchFields: [String] {
        [ip.description, device.name, note.name, typeText, modelText, device.workgroup, mac, vendor,
         ipv6Text, portsText, sharesText, comment, device.announced.joined(separator: " ")]
    }
}

/// An SSH sign-in or power action waiting for the user's details.
struct RemoteRequest: Identifiable {
    let ip: IPv4
    /// nil means a plain SSH session.
    let action: TerminalScript.PowerAction?
    var id: String { "\(ip)-\(action?.rawValue ?? "ssh")" }
}

@MainActor
final class ScanModel: ObservableObject {
    @Published var interfaces: [NetworkInterface] = []
    @Published var subnetText = ""
    @Published var preset = PortPreset.common
    @Published var customPorts = UserDefaults.standard.string(forKey: "customPorts") ?? "22, 80, 443, 8000-8100"
    @Published var speed = Speed(rawValue: UserDefaults.standard.string(forKey: "speed") ?? "") ?? .normal {
        didSet { UserDefaults.standard.set(speed.rawValue, forKey: "speed") }
    }
    @Published var highAccuracy = UserDefaults.standard.bool(forKey: "highAccuracy") {
        didSet { UserDefaults.standard.set(highAccuracy, forKey: "highAccuracy") }
    }
    @Published var tab = ListTab.results
    @Published var remoteRequest: RemoteRequest?
    /// Set to hand an address to the Nmap window.
    @Published var nmapTarget: String?
    @Published private(set) var devices: [IPv4: Device] = [:]
    @Published private(set) var offline: [IPv4: Known] = [:]
    @Published private(set) var library = Library()
    @Published private(set) var vendors = Vendors()
    @Published private(set) var isScanning = false
    @Published private(set) var deepScanning: IPv4?
    @Published private(set) var progress = 0.0
    @Published private(set) var status = "Ready"
    @Published private(set) var accessBlocked = false
    @Published var errorMessage: String?

    private var task: Task<Void, Never>?
    private var deepTask: Task<Void, Never>?
    private var scannedAt = Date()
    /// Addresses covered by the last scan that ran to the end.
    private var completed: Set<IPv4> = []
    private let folder: URL
    private var libraryFile: URL { folder.appendingPathComponent("library.json") }
    private var vendorFile: URL { folder.appendingPathComponent("oui.csv") }

    init(folder: URL? = nil) {
        self.folder = folder ?? FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("SubnetScanner")
        load()
        refreshInterfaces()
        subnetText = UserDefaults.standard.string(forKey: "subnet")
            ?? interfaces.first.map(suggestion) ?? "192.168.1.0/24"
    }

    // MARK: Saved data

    private func load() {
        if let data = try? Data(contentsOf: libraryFile) {
            if let saved = try? JSONDecoder().decode(Library.self, from: data) {
                library = saved
            } else {
                // Keep an unreadable file rather than overwrite the user's notes.
                let backup = folder.appendingPathComponent("library-unreadable-\(Int(Date().timeIntervalSince1970)).json")
                try? FileManager.default.moveItem(at: libraryFile, to: backup)
                errorMessage = "Saved notes could not be read and were set aside."
            }
        }
        if let text = try? String(contentsOf: vendorFile, encoding: .utf8) {
            vendors = Vendors(csv: text)
        }
    }

    private func save() {
        do {
            try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
            try JSONEncoder().encode(library).write(to: libraryFile, options: .atomic)
        } catch {
            errorMessage = "Could not save: \(error.localizedDescription)"
        }
    }

    func setNote(_ note: Note, for device: Device) {
        library.setNote(note, for: device)
        save()
    }

    func forget(_ ip: IPv4) {
        library.forget(ip)
        offline[ip] = nil
        save()
    }

    func addFavorites(_ rows: [Row]) {
        for row in rows {
            library.addFavorite(Favorite(ip: row.ip.description, mac: row.mac, name: row.displayName))
        }
        save()
        status = "Added \(count(rows.count)) to Favorites"
    }

    func removeFavorites(_ rows: [Row]) {
        for row in rows { library.removeFavorite(row.ip) }
        save()
    }

    // MARK: Table

    private func row(_ found: Device, presence: Presence, lastSeen: Date?) -> Row {
        var device = found
        let note = library.note(for: device)
        let key = device.ip.description
        let favorite = library.favorites[key]
        if device.name.isEmpty { device.name = favorite?.name ?? "" }
        let mac = [device.mac, note.mac, favorite?.mac ?? "", library.known[key]?.mac ?? ""]
            .first { !$0.isEmpty } ?? ""
        return Row(device: device, note: note, vendor: vendors.name(for: mac), presence: presence,
                   lastSeen: lastSeen, mac: mac, isFavorite: favorite != nil)
    }

    private func present(_ device: Device) -> Row {
        row(device, presence: device.repliedToPing || device.isThisMac ? .online : .silent, lastSeen: scannedAt)
    }

    var rows: [Row] {
        switch tab {
        case .results:
            let gone = offline.map { ip, known -> Row in
                var d = Device(ip: ip)
                d.name = known.name
                d.kind = known.kind
                d.mac = known.mac
                return row(d, presence: .offline, lastSeen: known.lastSeen)
            }
            return devices.values.map(present) + gone
        case .favorites:
            return library.favorites.values.compactMap { favorite in
                guard let ip = IPv4(favorite.ip) else { return nil }
                if let device = devices[ip] { return present(device) }
                let known = library.known[favorite.ip]
                var d = Device(ip: ip)
                d.name = favorite.name
                d.kind = known?.kind ?? ""
                return row(d, presence: completed.contains(ip) ? .offline : .unknown, lastSeen: known?.lastSeen)
            }
        }
    }

    // MARK: Scanning

    func refreshInterfaces() {
        interfaces = NetworkInterface.current()
    }

    /// Very large networks are narrowed to the /24 around this Mac.
    func suggestion(for interface: NetworkInterface) -> String {
        interface.prefix >= Subnet.minimumPrefix
            ? interface.subnet.description
            : Subnet(address: interface.address, prefix: 24).description
    }

    func start() {
        guard !isScanning else { return }
        let hosts: [IPv4]
        let label: String
        if tab == .favorites {
            hosts = library.favorites.keys.compactMap { IPv4($0) }.sorted()
            label = "favorites"
            guard !hosts.isEmpty else {
                errorMessage = "Add a device to Favorites first."
                return
            }
        } else {
            do {
                hosts = try Targets.parse(subnetText)
            } catch {
                errorMessage = error.localizedDescription
                return
            }
            label = subnetText.trimmingCharacters(in: .whitespaces)
            UserDefaults.standard.set(label, forKey: "subnet")
        }
        let ports: [UInt16]
        switch preset {
        case .quick: ports = Ports.quick
        case .common: ports = Ports.common
        case .extended: ports = Ports.extended
        case .all: ports = Ports.all
        case .custom:
            guard let parsed = Ports.parse(customPorts) else {
                errorMessage = "Enter ports like 22, 80, 8000-8100."
                return
            }
            ports = parsed
        }
        var options = ScanOptions(hosts: hosts, ports: ports)
        switch speed {
        case .gentle: options.parallel = 8
        case .normal: options.parallel = 48
        case .fast:
            options.parallel = 64
            options.timeoutMs = 600
        }
        if highAccuracy {
            options.timeoutMs *= 2
            options.pingAttempts = 4
        }

        UserDefaults.standard.set(customPorts, forKey: "customPorts")
        stopDeepScan()
        devices = [:]
        offline = [:]
        completed = []
        errorMessage = nil
        accessBlocked = false
        isScanning = true
        progress = 0
        status = "Scanning \(label)…"
        let started = Date()
        scannedAt = started

        task = Task {
            for await event in ScanEngine.scan(options) {
                if Task.isCancelled { break }
                switch event {
                case .device(let device):
                    devices[device.ip] = device
                case .progress(let done, let total):
                    // Publishing every step of a large range would swamp the interface.
                    if done == total || done % max(1, total / 500) == 0 {
                        progress = Double(done) / Double(max(1, total))
                        status = done == total
                            ? "Finishing up…"
                            : "Scanning \(label): \(done) of \(total) addresses"
                    }
                case .finished(let blocked):
                    finish(Set(hosts), started: started, blocked: blocked)
                }
            }
            if !Task.isCancelled { isScanning = false }
        }
    }

    private func finish(_ scanned: Set<IPv4>, started: Date, blocked: Bool) {
        accessBlocked = blocked
        let seconds = String(format: "%.1f", Date().timeIntervalSince(started))
        status = "\(count(devices.count)) found in \(seconds) s"
        // A blocked scan says nothing about which devices have gone.
        if !blocked {
            completed = scanned
            offline = Dictionary(uniqueKeysWithValues: library.missing(from: Set(devices.keys), among: scanned))
            if !offline.isEmpty { status += " · \(offline.count) seen before and now missing" }
            library.remember(Array(devices.values), at: started)
            save()
        }
        if !devices.isEmpty && devices.values.allSatisfy({ $0.mac.isEmpty }) {
            status += " · MAC addresses not shared by macOS"
        }
    }

    func stop() {
        task?.cancel()
        task = nil
        isScanning = false
        status = "Stopped · \(count(devices.count)) found"
    }

    /// Checks every TCP port of one device.
    func scanAllPorts(_ ip: IPv4) {
        guard !isScanning, deepScanning == nil else { return }
        deepScanning = ip
        status = "Checking all 65535 ports of \(ip)…"
        deepTask = Task {
            var result: Device?
            for await event in ScanEngine.scan(ScanOptions(hosts: [ip], ports: Ports.all)) {
                if case .device(let device) = event { result = device }
            }
            if Task.isCancelled { return }
            if let result, var device = devices[ip] {
                device.openPorts = Set(device.openPorts).union(result.openPorts).sorted()
                device.services.merge(result.services) { _, new in new }
                devices[ip] = device
                status = "\(ip): \(device.openPorts.count) open ports"
            } else {
                status = "\(ip) did not answer"
            }
            deepScanning = nil
        }
    }

    func stopDeepScan() {
        guard deepScanning != nil else { return }
        deepTask?.cancel()
        deepTask = nil
        deepScanning = nil
        status = "Port check stopped"
    }

    private func count(_ n: Int) -> String { n == 1 ? "1 device" : "\(n) devices" }

    // MARK: Actions

    func wake(_ rows: [Row]) {
        let targets = rows.filter { WakeOnLAN.bytes(of: $0.mac) != nil }
        guard !targets.isEmpty else {
            errorMessage = "Wake-on-LAN needs a MAC address. Type it in the details sidebar."
            return
        }
        errorMessage = nil
        let sent = targets.filter { WakeOnLAN.send(to: $0.mac) }.count
        status = sent > 0 ? "Wake-on-LAN sent to \(count(sent))" : "Could not send the Wake-on-LAN packet"
    }

    func runInTerminal(_ script: String) {
        open(temporary: script, name: "run.command", permissions: 0o700)
    }

    /// Opens the connection in whichever app handles .rdp files, such as Windows App.
    func remoteDesktop(_ ip: IPv4) {
        open(temporary: "full address:s:\(ip)\r\n", name: "\(ip).rdp", permissions: 0o600)
    }

    private func open(temporary text: String, name: String, permissions: Int) {
        do {
            let directory = FileManager.default.temporaryDirectory
                .appendingPathComponent("SubnetScanner-\(UUID().uuidString)")
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true,
                                                    attributes: [.posixPermissions: 0o700])
            let file = directory.appendingPathComponent(name)
            try text.write(to: file, atomically: true, encoding: .utf8)
            try FileManager.default.setAttributes([.posixPermissions: permissions], ofItemAtPath: file.path)
            if !NSWorkspace.shared.open(file) { errorMessage = "No app could open \(name)." }
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func openShare(_ ip: IPv4, _ share: String) {
        var parts = URLComponents()
        parts.scheme = "smb"
        parts.host = ip.description
        parts.path = "/" + share
        if let url = parts.url { NSWorkspace.shared.open(url) }
    }

    // MARK: Files

    private func choose(_ types: [UTType], message: String) -> URL? {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = types
        panel.message = message
        return panel.runModal() == .OK ? panel.url : nil
    }

    func importVendorList() {
        guard let url = choose([.commaSeparatedText], message: "Choose the IEEE registry file (oui.csv).") else { return }
        do {
            let text = try String(contentsOf: url, encoding: .utf8)
            let loaded = Vendors(csv: text)
            guard loaded.count > 0 else {
                errorMessage = "That file has no maker entries."
                return
            }
            try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
            try text.write(to: vendorFile, atomically: true, encoding: .utf8)
            vendors = loaded
            status = "Loaded \(loaded.count) maker prefixes"
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func loadAddressList() {
        guard let url = choose([.plainText, .commaSeparatedText],
                               message: "Choose a text file of addresses or ranges.") else { return }
        do {
            let text = try String(contentsOf: url, encoding: .utf8)
            _ = try Targets.parse(text)
            subnetText = text.split(whereSeparator: { $0 == "," || $0 == ";" || $0.isNewline })
                .map { $0.trimmingCharacters(in: .whitespaces) }
                .filter { !$0.isEmpty }
                .joined(separator: ", ")
            tab = .results
            errorMessage = nil
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func loadFavorites() {
        guard let url = choose([.xml], message: "Choose an XML list saved by this app.") else { return }
        let favorites = (try? Data(contentsOf: url)).map(XMLList.favorites) ?? []
        guard !favorites.isEmpty else {
            errorMessage = "No devices found in that file."
            return
        }
        favorites.forEach { library.addFavorite($0) }
        save()
        tab = .favorites
        status = "Loaded \(count(favorites.count)) into Favorites"
    }

    func export(_ rows: [Row], as format: ExportFormat) {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "scan.\(format.fileExtension)"
        guard panel.runModal() == .OK, let url = panel.url else { return }
        let lines = rows.map {
            ExportRow(device: $0.device, note: $0.note, vendor: $0.vendor,
                      status: $0.presence.label, lastSeen: $0.lastSeenText)
        }
        do {
            try format.text(lines).write(to: url, atomically: true, encoding: .utf8)
        } catch {
            errorMessage = error.localizedDescription
        }
    }
}

/// Ways to connect to a device. URLs are built only from its address and port number.
struct Service: Identifiable {
    let title: String
    let url: URL
    var id: URL { url }

    static func available(for device: Device) -> [Service] {
        device.openPorts.compactMap { port in
            let ip = device.ip.description
            let pair: (String, String)?
            switch port {
            case 80: pair = ("Web page (HTTP)", "http://\(ip)")
            case 443: pair = ("Web page (HTTPS)", "https://\(ip)")
            case 81, 3000, 5000, 8000, 8008, 8080, 8081, 8888, 9000, 9090, 10000:
                pair = ("Web page (port \(port))", "http://\(ip):\(port)")
            case 5001, 8006, 8443: pair = ("Secure web page (port \(port))", "https://\(ip):\(port)")
            case 32400: pair = ("Plex", "http://\(ip):32400/web")
            case 21: pair = ("FTP", "ftp://\(ip)")
            case 445: pair = ("Shared folders", "smb://\(ip)")
            case 5900: pair = ("Screen sharing", "vnc://\(ip)")
            default: pair = nil
            }
            guard let (title, text) = pair, let url = URL(string: text) else { return nil }
            return Service(title: title, url: url)
        }
    }

    /// The user's own saved link, limited to network schemes.
    static func custom(_ text: String) -> URL? {
        let trimmed = text.trimmingCharacters(in: .whitespaces)
        if trimmed.isEmpty { return nil }
        let full = trimmed.contains("://") ? trimmed : "http://" + trimmed
        guard let url = URL(string: full), let scheme = url.scheme?.lowercased(),
              ["http", "https", "ftp", "sftp", "ssh", "smb", "vnc", "rdp", "afp"].contains(scheme) else { return nil }
        return url
    }
}

func copyToClipboard(_ text: String) {
    NSPasteboard.general.clearContents()
    NSPasteboard.general.setString(text, forType: .string)
}
