import ScanCore
import SwiftUI

enum NmapTab: String, CaseIterable, Identifiable {
    case output = "Nmap Output"
    case ports = "Ports / Hosts"
    case topology = "Topology"
    case details = "Host Details"
    case scans = "Scans"
    var id: String { rawValue }
}

private enum SideList: String, CaseIterable, Identifiable {
    case hosts = "Hosts"
    case services = "Services"
    var id: String { rawValue }
}

struct NmapView: View {
    @ObservedObject var model: NmapModel
    @State var tab = NmapTab.output
    @State var hostID: String?
    @State private var side = SideList.hosts
    @State private var service: String?
    @State private var filter = ""
    @State private var editingProfile = false

    private var allHosts: [NmapHost] {
        (model.run?.hosts ?? []).filter { $0.state == "up" }
            .sorted { $0.id.localizedStandardCompare($1.id) == .orderedAscending }
    }

    private var hosts: [NmapHost] {
        let query = SearchQuery(filter)
        return allHosts.filter { host in
            query.matches([host.id, host.mac, host.vendor] + host.hostnames + host.osMatches
                + host.openPorts.flatMap { ["\($0.number)", $0.service, $0.versionText] })
        }
    }

    private var services: [String] {
        Set(allHosts.flatMap { $0.openPorts.map(\.service) }.filter { !$0.isEmpty }).sorted()
    }

    private var selectedHost: NmapHost? { allHosts.first { $0.id == hostID } }

    var body: some View {
        VStack(spacing: 0) {
            controls
            Divider()
            HSplitView {
                sidebar.frame(minWidth: 170, idealWidth: 200, maxWidth: 320)
                VStack(spacing: 0) {
                    Picker("View", selection: $tab) {
                        ForEach(NmapTab.allCases) { Text($0.rawValue).tag($0) }
                    }
                    .pickerStyle(.segmented)
                    .labelsHidden()
                    .padding(8)
                    content.frame(maxWidth: .infinity, maxHeight: .infinity)
                }
                .frame(minWidth: 560)
            }
            Divider()
            HStack {
                Text(model.status).font(.callout).foregroundStyle(.secondary).lineLimit(1)
                Spacer()
                if model.isRunning { ProgressView().controlSize(.small) }
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 6)
        }
        .frame(minWidth: 820, minHeight: 480)
        .sheet(isPresented: $editingProfile) { ProfileEditor(model: model) }
    }

    private var controls: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 10) {
                Text("Target")
                TextField("192.168.1.0/24", text: $model.target)
                    .textFieldStyle(.roundedBorder)
                    .frame(maxWidth: 260)
                    .onSubmit { model.start() }
                Picker("Profile", selection: $model.profileName) {
                    ForEach(model.profiles) { Text($0.name).tag($0.name) }
                }
                .frame(maxWidth: 300)
                Button("Edit profile…") { editingProfile = true }
                Spacer()
                if model.isRunning {
                    Button("Cancel") { model.cancel() }.keyboardShortcut(.cancelAction)
                } else {
                    Button("Scan") { model.start() }.keyboardShortcut("r")
                }
            }
            HStack(spacing: 10) {
                Text("Command")
                TextField("nmap …", text: $model.command)
                    .textFieldStyle(.roundedBorder)
                    .font(.body.monospaced())
                    .onSubmit { model.start() }
                Toggle("As administrator", isOn: Binding(
                    get: { model.asAdministrator || model.needsRoot },
                    set: { model.asAdministrator = $0 }))
                    .disabled(model.needsRoot)
                    .help("Runs in Terminal with sudo. Needed for SYN and UDP scans, OS detection and traceroute.")
                Toggle("In Terminal", isOn: Binding(
                    get: { model.inTerminal || model.asAdministrator || model.needsRoot },
                    set: { model.inTerminal = $0 }))
                    .disabled(model.asAdministrator || model.needsRoot)
                    .help("macOS blocks Nmap from your local network when the app runs it directly. Turn off only for other targets.")
            }
            if let message = model.errorMessage {
                Text(message).foregroundStyle(.red)
            } else if model.nmapPath == nil {
                Text("Nmap is not installed. Run: brew install nmap").foregroundStyle(.red)
            } else if !model.asAdministrator && !model.needsRoot && model.command.contains(" -A") {
                Text("Without administrator rights, -A skips OS detection and traceroute.")
                    .font(.callout).foregroundStyle(.secondary)
            }
        }
        .padding(10)
    }

    private var sidebar: some View {
        VStack(spacing: 6) {
            Picker("List", selection: $side) {
                ForEach(SideList.allCases) { Text($0.rawValue).tag($0) }
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            if side == .hosts {
                TextField("Filter hosts", text: $filter).textFieldStyle(.roundedBorder)
                List(hosts, selection: $hostID) { host in
                    Label(host.title, systemImage: icon(host)).tag(host.id)
                }
            } else {
                List(services, id: \.self, selection: $service) { Text($0) }
                    .onChange(of: service) { if service != nil { tab = .ports } }
            }
        }
        .padding(6)
    }

    private func icon(_ host: NmapHost) -> String {
        let os = host.osMatches.first?.lowercased() ?? ""
        if os.contains("windows") { return "pc" }
        if os.contains("mac") || os.contains("apple") || os.contains("ios") { return "apple.logo" }
        if os.contains("linux") { return "server.rack" }
        return "desktopcomputer"
    }

    @ViewBuilder
    private var content: some View {
        switch tab {
        case .output: outputView
        case .ports: portsView
        case .topology:
            TopologyView(nodes: Topology.layout(allHosts), selection: $hostID)
        case .details: detailsView
        case .scans: ScansView(model: model)
        }
    }

    private var outputView: some View {
        ScrollView {
            Text(verbatim: model.output.isEmpty ? "Press Scan to run Nmap." : model.output)
                .font(.system(.callout, design: .monospaced))
                .textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(10)
        }
        .defaultScrollAnchor(model.isRunning ? .bottom : .top)
    }

    private struct PortLine: Identifiable {
        let host: String
        let port: NmapPort
        var id: String { "\(host)-\(port.id)" }
    }

    private var portLines: [PortLine] {
        if side == .services, let service {
            return allHosts.flatMap { host in
                host.openPorts.filter { $0.service == service }.map { PortLine(host: host.title, port: $0) }
            }
        }
        let chosen = selectedHost.map { [$0] } ?? allHosts
        return chosen.flatMap { host in host.ports.map { PortLine(host: host.title, port: $0) } }
    }

    private var portsView: some View {
        Table(portLines) {
            TableColumn("Host") { Text(verbatim: $0.host) }.width(min: 100, ideal: 160)
            TableColumn("Port") { Text(verbatim: "\($0.port.number)").monospacedDigit() }.width(55)
            TableColumn("Protocol") { Text($0.port.transport) }.width(60)
            TableColumn("State") { line in
                Text(line.port.state).foregroundStyle(line.port.state == "open" ? .green : .secondary)
            }
            .width(min: 60, ideal: 90)
            TableColumn("Service") { Text(verbatim: $0.port.service) }.width(min: 70, ideal: 100)
            TableColumn("Version") { Text(verbatim: $0.port.versionText).help($0.port.versionText) }
        }
    }

    @ViewBuilder
    private var detailsView: some View {
        if let host = selectedHost ?? allHosts.first {
            ScrollView {
                VStack(alignment: .leading, spacing: 10) {
                    Text(verbatim: host.title).font(.title3)
                    line("State", host.state)
                    line("Open ports", "\(host.openPorts.count) of \(host.ports.count) reported")
                    line("IPv4", host.address)
                    line("IPv6", host.ipv6)
                    line("MAC", [host.mac, host.vendor].filter { !$0.isEmpty }.joined(separator: "  "))
                    line("Hostnames", host.hostnames.joined(separator: ", "))
                    line("Operating system", host.osMatches.prefix(5).joined(separator: "\n"))
                    line("Uptime", host.uptimeSeconds.map { "\($0 / 86400) d \($0 % 86400 / 3600) h" } ?? "")
                    line("Network distance", host.distance.map { "\($0) hop(s)" } ?? "")
                    line("Traceroute", host.hops.map { "\($0.ttl)  \($0.address)  \($0.name)  \($0.rtt) ms" }
                        .joined(separator: "\n"))
                    scripts("Host scripts", host.scripts)
                    ForEach(host.ports.filter { !$0.scripts.isEmpty }) { port in
                        scripts("\(port.id) \(port.service)", port.scripts)
                    }
                }
                .padding(12)
                .frame(maxWidth: .infinity, alignment: .leading)
            }
        } else {
            Text("No hosts yet").foregroundStyle(.secondary)
        }
    }

    @ViewBuilder
    private func line(_ title: String, _ value: String) -> some View {
        if !value.isEmpty {
            VStack(alignment: .leading, spacing: 2) {
                Text(title).font(.caption).foregroundStyle(.secondary)
                Text(verbatim: value).textSelection(.enabled)
            }
        }
    }

    @ViewBuilder
    private func scripts(_ title: String, _ list: [NmapScript]) -> some View {
        if !list.isEmpty {
            Divider()
            Text(verbatim: title).font(.headline)
            ForEach(list, id: \.self) { script in
                Text(verbatim: "\(script.id):\n\(script.output)")
                    .font(.system(.callout, design: .monospaced))
                    .textSelection(.enabled)
            }
        }
    }
}

/// Hosts around this Mac, one ring per network hop.
struct TopologyView: View {
    let nodes: [TopologyNode]
    @Binding var selection: String?
    @State private var zoom = 1.0

    var body: some View {
        VStack(spacing: 4) {
            GeometryReader { proxy in
                let points = positions(in: proxy.size)
                ZStack {
                    Canvas { context, size in
                        let centre = CGPoint(x: size.width / 2, y: size.height / 2)
                        for depth in 1...max(1, nodes.map(\.depth).max() ?? 1) {
                            let r = radius(size) * Double(depth)
                            context.stroke(Path(ellipseIn: CGRect(x: centre.x - r, y: centre.y - r, width: 2 * r, height: 2 * r)),
                                           with: .color(.secondary.opacity(0.2)))
                        }
                        for node in nodes {
                            guard let parent = node.parent, let a = points[parent], let b = points[node.id] else { continue }
                            var path = Path()
                            path.move(to: a)
                            path.addLine(to: b)
                            context.stroke(path, with: .color(.secondary.opacity(0.6)))
                        }
                    }
                    ForEach(nodes) { node in
                        VStack(spacing: 2) {
                            Circle()
                                .fill(color(node))
                                .frame(width: size(node), height: size(node))
                                .overlay(Circle().stroke(.primary, lineWidth: selection == node.id ? 2 : 0))
                            Text(verbatim: node.label).font(.caption2).lineLimit(1)
                        }
                        .position(points[node.id] ?? .zero)
                        .onTapGesture { selection = node.id }
                        .help(node.openPorts.map { "\(node.label): \($0) open ports" } ?? node.label)
                    }
                }
            }
            .clipped()
            HStack {
                Text("Green: under 3 open ports · Yellow: 3 to 6 · Red: more than 6 · Grey: no port data or router")
                    .font(.caption).foregroundStyle(.secondary)
                Spacer()
                Slider(value: $zoom, in: 0.5...2.5) { Text("Zoom") }.frame(width: 200)
            }
            .padding(.horizontal, 10)
            .padding(.bottom, 4)
        }
    }

    private func radius(_ size: CGSize) -> Double {
        let deepest = Double(max(1, nodes.map(\.depth).max() ?? 1))
        return max(40, (min(size.width, size.height) / 2 - 40) / deepest) * zoom
    }

    private func positions(in size: CGSize) -> [String: CGPoint] {
        let step = radius(size)
        return Dictionary(uniqueKeysWithValues: nodes.map { node in
            let r = step * Double(node.depth)
            return (node.id, CGPoint(x: size.width / 2 + r * cos(node.angle), y: size.height / 2 + r * sin(node.angle)))
        })
    }

    private func color(_ node: TopologyNode) -> Color {
        if node.id == Topology.root { return .blue }
        guard let open = node.openPorts, open > 0 else { return .gray }
        return open < 3 ? .green : (open <= 6 ? .yellow : .red)
    }

    private func size(_ node: TopologyNode) -> Double {
        node.id == Topology.root ? 18 : 12 + Double(min(node.openPorts ?? 0, 10))
    }
}

/// Past scans: reopen, save, delete or compare two of them.
struct ScansView: View {
    @ObservedObject var model: NmapModel
    @State private var first: URL?
    @State private var second: URL?

    private var differences: String? {
        guard let a = model.history.first(where: { $0.id == first }),
              let b = model.history.first(where: { $0.id == second }) else { return nil }
        let lines = NmapDiff.compare(a.run, b.run)
        return lines.isEmpty ? "No differences in hosts, open ports, versions or operating system." : lines.joined(separator: "\n")
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Button("Open XML…") { model.openFile() }
                Spacer()
            }
            List(model.history) { scan in
                HStack {
                    Text(verbatim: scan.title).lineLimit(1).truncationMode(.middle).help(scan.title)
                    Spacer()
                    Button("Show") { model.show(scan) }.disabled(model.isRunning)
                    Button("Save…") { model.save(scan) }
                    Button("Delete", systemImage: "trash") { model.delete(scan) }.labelStyle(.iconOnly)
                }
            }
            .frame(minHeight: 120)
            Text("Compare").font(.headline)
            HStack {
                picker("Earlier", $first)
                picker("Later", $second)
            }
            ScrollView {
                Text(verbatim: differences ?? "Choose two scans.")
                    .font(.system(.callout, design: .monospaced))
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            .frame(minHeight: 100)
        }
        .padding(10)
    }

    private func picker(_ title: String, _ selection: Binding<URL?>) -> some View {
        Picker(title, selection: selection) {
            Text("—").tag(URL?.none)
            ForEach(model.history) { Text(verbatim: $0.title).tag(URL?.some($0.id)) }
        }
    }
}

struct ProfileEditor: View {
    @ObservedObject var model: NmapModel
    @Environment(\.dismiss) private var dismiss
    @State private var name = ""
    @State private var options = NmapOptions()

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("New or changed profile").font(.headline)
            TextField("Profile name", text: $name)
            LazyVGrid(columns: [GridItem(.flexible(), alignment: .leading), GridItem(.flexible(), alignment: .leading)],
                      alignment: .leading, spacing: 6) {
                ForEach(NmapOptions.switches, id: \.flag) { item in
                    Toggle("\(item.title) (\(item.flag))", isOn: Binding(
                        get: { options.flags.contains(item.flag) },
                        set: { if $0 { options.flags.insert(item.flag) } else { options.flags.remove(item.flag) } }))
                }
            }
            Picker("Timing", selection: $options.timing) {
                Text("Default").tag(Int?.none)
                ForEach(0...5, id: \.self) { Text("T\($0)").tag(Int?.some($0)) }
            }
            TextField("Ports, e.g. 22,80,1000-2000", text: $options.ports)
            TextField("Scripts, e.g. default or http-title", text: $options.scripts)
            TextField("Other options", text: $options.extra)
            Text(verbatim: NmapCommand.display(options.arguments))
                .font(.system(.callout, design: .monospaced))
                .textSelection(.enabled)
            HStack {
                if model.customProfiles.contains(where: { $0.name == model.profileName }) {
                    Button("Delete “\(model.profileName)”") {
                        model.deleteCurrentProfile()
                        dismiss()
                    }
                }
                Spacer()
                Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Save profile") {
                    model.saveProfile(name: name, arguments: options.arguments)
                    dismiss()
                }
                .disabled(name.trimmingCharacters(in: .whitespaces).isEmpty)
            }
        }
        .textFieldStyle(.roundedBorder)
        .padding()
        .frame(width: 560)
        .onAppear(perform: load)
    }

    /// Starts from the selected profile.
    private func load() {
        guard let profile = model.profiles.first(where: { $0.name == model.profileName }) else { return }
        if !NmapProfile.builtIn.contains(profile) { name = profile.name }
        let known = Set(NmapOptions.switches.map(\.flag))
        var rest: [String] = []
        var arguments = profile.arguments[...]
        while let argument = arguments.popFirst() {
            if known.contains(argument) {
                options.flags.insert(argument)
            } else if argument.count == 3, argument.hasPrefix("-T"), let level = Int(argument.suffix(1)) {
                options.timing = level
            } else if argument == "-p", let value = arguments.popFirst() {
                options.ports = value
            } else if argument == "--script", let value = arguments.popFirst() {
                options.scripts = value
            } else {
                rest.append(argument)
            }
        }
        options.extra = rest.joined(separator: " ")
    }
}
