import AppKit
import ScanCore
import UniformTypeIdentifiers

/// A finished or opened scan.
struct SavedScan: Identifiable {
    let file: URL
    let run: NmapRun
    var id: URL { file }
    var title: String {
        let when = run.started?.formatted(date: .abbreviated, time: .shortened) ?? file.lastPathComponent
        return "\(when) · \(run.shortCommand)"
    }
}

@MainActor
final class NmapModel: ObservableObject {
    static let shared = NmapModel()

    @Published var target = "" { didSet { if target != oldValue { rebuildCommand() } } }
    @Published var profileName = "Quick scan" { didSet { if profileName != oldValue { rebuildCommand() } } }
    @Published var command = ""
    @Published var asAdministrator = false
    /// On by default: macOS blocks Nmap from the local network when the app starts it directly.
    @Published var inTerminal = UserDefaults.standard.object(forKey: "nmapInTerminal") as? Bool ?? true {
        didSet { UserDefaults.standard.set(inTerminal, forKey: "nmapInTerminal") }
    }
    @Published private(set) var customProfiles: [NmapProfile] = []
    @Published private(set) var output = ""
    @Published private(set) var run: NmapRun?
    @Published private(set) var history: [SavedScan] = []
    @Published private(set) var isRunning = false
    @Published private(set) var status = "Ready"
    @Published var errorMessage: String?
    @Published private(set) var nmapPath = NmapCommand.installed

    private var process: Process?
    private var watcher: Task<Void, Never>?
    private var generation = 0
    private let folder: URL
    private var scansFolder: URL { folder.appendingPathComponent("scans") }
    private var profilesFile: URL { folder.appendingPathComponent("nmap-profiles.json") }

    var profiles: [NmapProfile] { NmapProfile.builtIn + customProfiles }

    init(folder: URL? = nil) {
        self.folder = folder ?? FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("SubnetScanner")
        if let data = try? Data(contentsOf: profilesFile),
           let saved = try? JSONDecoder().decode([NmapProfile].self, from: data) {
            customProfiles = saved
        }
        loadHistory()
        target = NetworkInterface.current().first.map { Subnet(address: $0.address, prefix: 24).description } ?? ""
        rebuildCommand()
    }

    func rebuildCommand() {
        guard let profile = profiles.first(where: { $0.name == profileName }) else { return }
        let targets = target.split(whereSeparator: { $0 == " " || $0 == "," }).map(String.init)
        command = NmapCommand.display(profile.arguments + targets)
    }

    var needsRoot: Bool {
        (try? NmapCommand.arguments(from: command)).map(NmapCommand.needsRoot) ?? false
    }

    // MARK: Profiles

    func saveProfile(name: String, arguments: [String]) {
        let clean = name.trimmingCharacters(in: .whitespaces)
        guard !clean.isEmpty, !NmapProfile.builtIn.contains(where: { $0.name == clean }) else {
            errorMessage = "Choose a name that is not a built-in profile."
            return
        }
        customProfiles.removeAll { $0.name == clean }
        customProfiles.append(NmapProfile(name: clean, arguments: arguments))
        persistProfiles()
        profileName = clean
        rebuildCommand()
    }

    func deleteCurrentProfile() {
        customProfiles.removeAll { $0.name == profileName }
        persistProfiles()
        profileName = "Quick scan"
    }

    private func persistProfiles() {
        do {
            try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
            try JSONEncoder().encode(customProfiles).write(to: profilesFile, options: .atomic)
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    // MARK: Running

    func start() {
        guard !isRunning else { return }
        nmapPath = NmapCommand.installed
        guard let nmap = nmapPath else {
            errorMessage = "Nmap is not installed. Run: brew install nmap"
            return
        }
        let arguments: [String]
        do {
            arguments = try NmapCommand.arguments(from: command)
        } catch {
            errorMessage = error.localizedDescription
            return
        }
        errorMessage = nil
        do {
            try FileManager.default.createDirectory(at: scansFolder, withIntermediateDirectories: true,
                                                    attributes: [.posixPermissions: 0o700])
        } catch {
            errorMessage = error.localizedDescription
            return
        }
        let stamp = "\(Int(Date().timeIntervalSince1970))-\(UUID().uuidString.prefix(6))"
        let xml = scansFolder.appendingPathComponent("\(stamp).xml")
        generation += 1
        run = nil
        output = ""
        isRunning = true
        status = "Scanning…"
        let administrator = asAdministrator || NmapCommand.needsRoot(arguments)
        if administrator || inTerminal {
            startInTerminal(nmap: nmap, arguments: arguments, xml: xml, stamp: stamp, administrator: administrator)
        } else {
            startDirectly(nmap: nmap, arguments: arguments, xml: xml)
        }
    }

    private func startDirectly(nmap: String, arguments: [String], xml: URL) {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: nmap)
        process.arguments = arguments + ["-oX", xml.path]
        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = pipe
        process.standardInput = FileHandle.nullDevice
        do {
            try process.run()
        } catch {
            isRunning = false
            errorMessage = error.localizedDescription
            return
        }
        self.process = process
        let current = generation
        DispatchQueue.global(qos: .userInitiated).async {
            while true {
                let data = pipe.fileHandleForReading.availableData
                if data.isEmpty { break }
                let text = String(decoding: data, as: UTF8.self)
                DispatchQueue.main.async { MainActor.assumeIsolated { self.append(text, current) } }
            }
            process.waitUntilExit()
            let code = process.terminationStatus
            DispatchQueue.main.async { MainActor.assumeIsolated { self.complete(xml, code: code, current) } }
        }
    }

    private func startInTerminal(nmap: String, arguments: [String], xml: URL, stamp: String, administrator: Bool) {
        let text = scansFolder.appendingPathComponent("\(stamp).nmap")
        let done = scansFolder.appendingPathComponent("\(stamp).status")
        let script = NmapCommand.terminalScript(nmap: nmap, arguments: arguments, xml: xml.path,
                                                text: text.path, status: done.path, administrator: administrator)
        let file = scansFolder.appendingPathComponent("\(stamp).command")
        do {
            try script.write(to: file, atomically: true, encoding: .utf8)
            try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: file.path)
        } catch {
            isRunning = false
            errorMessage = error.localizedDescription
            return
        }
        guard NSWorkspace.shared.open(file) else {
            isRunning = false
            errorMessage = "Could not open Terminal."
            return
        }
        status = administrator ? "Waiting for Terminal. Type your password there." : "Scanning in Terminal…"
        let current = generation
        watcher = Task {
            while !Task.isCancelled && !FileManager.default.fileExists(atPath: done.path) {
                try? await Task.sleep(for: .seconds(1))
                if let latest = try? String(contentsOf: text, encoding: .utf8), current == generation {
                    output = latest
                }
            }
            if Task.isCancelled { return }
            let code = Int32((try? String(contentsOf: done, encoding: .utf8))?
                .trimmingCharacters(in: .whitespacesAndNewlines) ?? "") ?? 1
            if let latest = try? String(contentsOf: text, encoding: .utf8) { output = latest }
            try? FileManager.default.removeItem(at: done)
            try? FileManager.default.removeItem(at: text)
            complete(xml, code: code, current)
        }
    }

    private func append(_ text: String, _ current: Int) {
        guard current == generation else { return }
        output += text
        // Very verbose scans are trimmed so the view stays responsive.
        if output.utf8.count > 400_000 { output = "…\n" + String(output.suffix(300_000)) }
    }

    private func complete(_ xml: URL, code: Int32, _ current: Int) {
        guard current == generation, isRunning else { return }
        isRunning = false
        process = nil
        let parsed = (try? Data(contentsOf: xml)).flatMap(NmapRun.parse)
        if let parsed, parsed.finished {
            run = parsed
            history.insert(SavedScan(file: xml, run: parsed), at: 0)
            status = parsed.summary
        } else {
            try? FileManager.default.removeItem(at: xml)
            status = "Nmap did not finish (exit code \(code)). See the output."
        }
    }

    func cancel() {
        guard isRunning else { return }
        generation += 1
        process?.terminate()
        process = nil
        let wasInTerminal = watcher != nil
        watcher?.cancel()
        watcher = nil
        isRunning = false
        status = wasInTerminal ? "Stopped waiting. Press Control-C in Terminal to end the scan." : "Cancelled"
    }

    // MARK: History and files

    private func loadHistory() {
        let files = (try? FileManager.default.contentsOfDirectory(at: scansFolder, includingPropertiesForKeys: nil)) ?? []
        history = files.filter { $0.pathExtension == "xml" }
            .compactMap { file in
                (try? Data(contentsOf: file)).flatMap(NmapRun.parse).map { SavedScan(file: file, run: $0) }
            }
            .sorted { ($0.run.started ?? .distantPast) > ($1.run.started ?? .distantPast) }
    }

    func show(_ scan: SavedScan) {
        guard !isRunning else { return }
        run = scan.run
        status = scan.run.summary
        output = "Command: \(scan.run.shortCommand)\n\(scan.run.summary)\n"
    }

    func delete(_ scan: SavedScan) {
        // Only files the app itself created are removed; opened files are just unlisted.
        if scan.file.deletingLastPathComponent().standardizedFileURL == scansFolder.standardizedFileURL {
            try? FileManager.default.trashItem(at: scan.file, resultingItemURL: nil)
        }
        history.removeAll { $0.id == scan.id }
    }

    func openFile() {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [.xml]
        panel.message = "Open an Nmap XML file."
        guard panel.runModal() == .OK, let url = panel.url else { return }
        guard let parsed = (try? Data(contentsOf: url)).flatMap(NmapRun.parse) else {
            errorMessage = "That is not an Nmap XML file."
            return
        }
        errorMessage = nil
        let scan = SavedScan(file: url, run: parsed)
        history.removeAll { $0.id == url }
        history.insert(scan, at: 0)
        show(scan)
    }

    func save(_ scan: SavedScan) {
        let panel = NSSavePanel()
        panel.allowedContentTypes = [.xml]
        panel.nameFieldStringValue = "nmap-scan.xml"
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do {
            try Data(contentsOf: scan.file).write(to: url, options: .atomic)
        } catch {
            errorMessage = error.localizedDescription
        }
    }
}
