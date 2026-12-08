import ScanCore
import SwiftUI

struct ContentView: View {
    @StateObject private var model: ScanModel
    @State private var selection: Set<IPv4> = []
    @State private var sortOrder = [KeyPathComparator(\Row.ip)]
    @State private var search = ""
    @State private var showDetails = true
    @SceneStorage("columns") private var columns: TableColumnCustomization<Row>
    @Environment(\.openWindow) private var openWindow

    @MainActor init(model: ScanModel? = nil) {
        _model = StateObject(wrappedValue: model ?? ScanModel())
    }

    private var rows: [Row] {
        let query = SearchQuery(search)
        return model.rows.filter { query.matches($0.searchFields) }.sorted(using: sortOrder)
    }

    private func selected(_ ids: Set<IPv4>) -> [Row] {
        model.rows.filter { ids.contains($0.id) }.sorted { $0.ip < $1.ip }
    }

    var body: some View {
        VStack(spacing: 0) {
            controls
            if model.accessBlocked { blockedWarning }
            Divider()
            table
            Divider()
            statusBar
        }
        .frame(minWidth: 900, minHeight: 440)
        .searchable(text: $search, prompt: "Filter: word, \"phrase\", -exclude")
        .toolbar { toolbarItems }
        .onChange(of: model.nmapTarget) {
            guard let target = model.nmapTarget else { return }
            NmapModel.shared.target = target
            model.nmapTarget = nil
            openWindow(id: "nmap")
        }
        .sheet(item: $model.remoteRequest) { RemoteSheet(request: $0, model: model) }
        .inspector(isPresented: $showDetails) {
            Group {
                if selection.count == 1, let row = selected(selection).first {
                    DetailView(row: row, model: model).id(row.id)
                } else {
                    Text(selection.count > 1 ? "\(selection.count) devices selected" : "Select a device")
                        .foregroundStyle(.secondary)
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                }
            }
            .inspectorColumnWidth(min: 230, ideal: 270, max: 440)
        }
    }

    @ToolbarContentBuilder
    private var toolbarItems: some ToolbarContent {
        ToolbarItemGroup {
            Button("Nmap", systemImage: "scope") { openWindow(id: "nmap") }
                .help("Open the Nmap window")
            Menu {
                Section("Save list as") {
                    ForEach(ExportFormat.allCases) { format in
                        Button(format.rawValue) { model.export(rows, as: format) }
                    }
                }
                .disabled(rows.isEmpty || model.isScanning)
                Section("Load") {
                    Button("Favorites from XML…") { model.loadFavorites() }
                    Button("Address list from a text file…") { model.loadAddressList() }
                    Button("Maker list (oui.csv)…") { model.importVendorList() }
                }
            } label: {
                Label("Lists", systemImage: "square.and.arrow.up")
            }
            Menu {
                Picker("Scan speed", selection: $model.speed) {
                    ForEach(Speed.allCases) { Text($0.rawValue).tag($0) }
                }
                .pickerStyle(.inline)
                Toggle("High-accuracy scanning (slower)", isOn: $model.highAccuracy)
            } label: {
                Label("Options", systemImage: "gearshape")
            }
            Button("Details", systemImage: "sidebar.trailing") { showDetails.toggle() }
        }
    }

    private var controls: some View {
        HStack(spacing: 10) {
            Picker("List", selection: $model.tab) {
                ForEach(ListTab.allCases) { Text($0.rawValue).tag($0) }
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .fixedSize()

            if model.tab == .results {
                Menu {
                    ForEach(model.interfaces) { interface in
                        Button("\(interface.name): \(model.suggestion(for: interface))") {
                            model.subnetText = model.suggestion(for: interface)
                        }
                        // Offered only when it differs from the network's real range.
                        let classC = Subnet(address: interface.address, prefix: 24).description
                        if classC != model.suggestion(for: interface) {
                            Button("\(interface.name): class C (\(classC))") { model.subnetText = classC }
                        }
                    }
                    Divider()
                    Button("Refresh list") { model.refreshInterfaces() }
                } label: {
                    Label("Network", systemImage: "network")
                }
                .fixedSize()

                TextField("192.168.1.1-254, 10.0.0.0/24", text: $model.subnetText)
                    .textFieldStyle(.roundedBorder)
                    .font(.body.monospaced())
                    .frame(minWidth: 180, maxWidth: 320)
                    .onSubmit { model.start() }
                    .accessibilityLabel("IP ranges")
            }

            Picker("Ports", selection: $model.preset) {
                ForEach(PortPreset.allCases) { Text($0.rawValue).tag($0) }
            }
            .fixedSize()

            if model.preset == .custom {
                TextField("22, 80, 8000-8100", text: $model.customPorts)
                    .textFieldStyle(.roundedBorder)
                    .onSubmit { model.start() }
                    .accessibilityLabel("Custom ports")
            }

            if let message = model.errorMessage {
                Text(message).foregroundStyle(.red).lineLimit(2)
            }
            Spacer()
            if model.isScanning {
                Button("Stop") { model.stop() }.keyboardShortcut(.cancelAction)
            } else {
                Button(model.tab == .favorites ? "Scan Favorites" : "Scan") { model.start() }
                    .keyboardShortcut("r")
            }
        }
        .padding(10)
    }

    private var blockedWarning: some View {
        HStack {
            Label("macOS blocked the connections. Allow Advanced IP Scanner under Local Network, then scan again.",
                  systemImage: "exclamationmark.triangle.fill")
            Spacer()
            Button("Open Settings") {
                let link = "x-apple.systempreferences:com.apple.preference.security?Privacy_LocalNetwork"
                if let url = URL(string: link) { NSWorkspace.shared.open(url) }
            }
        }
        .padding(.horizontal, 10)
        .padding(.bottom, 8)
    }

    private var table: some View {
        // Right-click a column header to show or hide columns; drag to reorder.
        Table(of: Row.self, selection: $selection, sortOrder: $sortOrder, columnCustomization: $columns) {
            identityColumns
            detailColumns
        } rows: {
            ForEach(rows) { TableRow($0) }
        }
        .contextMenu(forSelectionType: IPv4.self) { ids in
            RowActions(rows: selected(ids), model: model)
        } primaryAction: { ids in
            if let row = selected(ids).first,
               let url = Service.custom(row.note.url)
                ?? Service.available(for: row.device).first(where: { $0.url.scheme?.hasPrefix("http") == true })?.url {
                NSWorkspace.shared.open(url)
            }
        }
        .overlay {
            if rows.isEmpty && !model.isScanning {
                if model.tab == .favorites {
                    ContentUnavailableView("No favorites", systemImage: "star",
                                           description: Text("Right-click a device in Results and choose Add to Favorites."))
                } else {
                    ContentUnavailableView("No devices to show", systemImage: "dot.radiowaves.left.and.right",
                                           description: Text("Enter IP ranges and press Scan. Only scan networks you are allowed to."))
                }
            }
        }
    }

    @TableColumnBuilder<Row, KeyPathComparator<Row>>
    private var identityColumns: some TableColumnContent<Row, KeyPathComparator<Row>> {
        TableColumn("", value: \Row.presence) { (row: Row) in PresenceDot(presence: row.presence) }
            .width(22)
            .customizationID("status")
        TableColumn("IP address", value: \Row.ip) { (row: Row) in
            HStack(spacing: 4) {
                Text(row.ip.description).monospacedDigit()
                if row.isFavorite {
                    Image(systemName: "star.fill").font(.caption2).foregroundStyle(.orange)
                        .accessibilityLabel("Favorite")
                }
            }
        }
        .width(min: 110, ideal: 125)
        .customizationID("ip")
        TableColumn("Name", value: \Row.displayName) { (row: Row) in Text(verbatim: row.displayName) }
            .width(min: 90, ideal: 130)
            .customizationID("name")
        TableColumn("Type (guess)", value: \Row.typeText) { (row: Row) in Text(row.typeText) }
            .width(min: 80, ideal: 140)
            .customizationID("type")
        TableColumn("Model", value: \Row.modelText) { (row: Row) in Text(verbatim: row.modelText) }
            .width(min: 60, ideal: 90)
            .customizationID("model")
        TableColumn("MAC address", value: \Row.mac) { (row: Row) in Text(verbatim: row.mac).monospaced() }
            .width(min: 80, ideal: 115)
            .customizationID("mac")
        TableColumn("Maker", value: \Row.vendor) { (row: Row) in Text(verbatim: row.vendor) }
            .width(min: 60, ideal: 90)
            .customizationID("maker")
    }

    @TableColumnBuilder<Row, KeyPathComparator<Row>>
    private var detailColumns: some TableColumnContent<Row, KeyPathComparator<Row>> {
        TableColumn("Shared folders", value: \Row.sharesText) { (row: Row) in Text(verbatim: row.sharesText) }
            .width(min: 70, ideal: 100)
            .customizationID("shares")
        TableColumn("Open ports", value: \Row.portsText) { (row: Row) in Text(row.portsText).monospacedDigit() }
            .width(min: 70, ideal: 100)
            .customizationID("ports")
        TableColumn("IPv6", value: \Row.ipv6Text) { (row: Row) in
            Text(row.ipv6Text).monospaced().help(row.ipv6Text)
        }
        .width(min: 60, ideal: 90)
        .customizationID("ipv6")
        TableColumn("Latency", value: \Row.latencyKey) { (row: Row) in Text(row.device.latencyText).monospacedDigit() }
            .width(min: 55, ideal: 60)
            .customizationID("latency")
        TableColumn("Comment", value: \Row.comment) { (row: Row) in Text(verbatim: row.comment) }
            .width(min: 60, ideal: 100)
            .customizationID("comment")
        TableColumn("Last seen", value: \Row.lastSeenKey) { (row: Row) in Text(row.lastSeenText) }
            .width(min: 80, ideal: 130)
            .customizationID("seen")
    }

    private var statusBar: some View {
        HStack {
            Text(model.status).font(.callout).foregroundStyle(.secondary)
            Spacer()
            if model.isScanning {
                ProgressView(value: model.progress).frame(width: 180)
            } else if model.deepScanning != nil {
                ProgressView().controlSize(.small)
                Button("Stop port check") { model.stopDeepScan() }.controlSize(.small)
            }
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 6)
    }
}

/// The actions for one or more devices, used by the right-click menu and the sidebar.
struct RowActions: View {
    let rows: [Row]
    @ObservedObject var model: ScanModel

    var body: some View {
        if rows.count == 1, let row = rows.first {
            Menu("Open") {
                if let url = Service.custom(row.note.url) {
                    Button("Saved link") { NSWorkspace.shared.open(url) }
                }
                ForEach(Service.available(for: row.device)) { service in
                    Button(service.title) { NSWorkspace.shared.open(service.url) }
                }
                ForEach(row.device.shares, id: \.self) { share in
                    if share.type == "Disk" {
                        Button("Folder: \(share.name)") { model.openShare(row.ip, share.name) }
                    }
                }
                Button("Remote Desktop (RDP)") { model.remoteDesktop(row.ip) }
            }
            Menu("Tools") {
                ForEach(TerminalScript.Tool.allCases, id: \.self) { tool in
                    Button(tool.rawValue) { model.runInTerminal(TerminalScript.tool(tool, row.ip)) }
                }
                Button("SSH…") { model.remoteRequest = RemoteRequest(ip: row.ip, action: nil) }
                Divider()
                Button("Scan all ports") { model.scanAllPorts(row.ip) }
                    .disabled(!row.presence.isPresent || model.isScanning || model.deepScanning != nil)
                Button("Scan with Nmap") { model.nmapTarget = row.ip.description }
            }
        }
        Menu("Power") {
            Button("Wake-on-LAN") { model.wake(rows) }
            if rows.count == 1, let row = rows.first {
                Divider()
                ForEach(TerminalScript.PowerAction.allCases, id: \.self) { action in
                    Button("\(action.rawValue)…") {
                        model.remoteRequest = RemoteRequest(ip: row.ip, action: action)
                    }
                }
            }
        }
        if rows.contains(where: { !$0.isFavorite }) {
            Button("Add to Favorites") { model.addFavorites(rows) }
        }
        if rows.contains(where: \.isFavorite) {
            Button("Remove from Favorites") { model.removeFavorites(rows) }
        }
        if rows.count == 1, let row = rows.first {
            Divider()
            Button("Copy IP address") { copyToClipboard(row.ip.description) }
            if !row.mac.isEmpty {
                Button("Copy MAC address") { copyToClipboard(row.mac) }
            }
            if row.presence == .offline && model.tab == .results {
                Button("Forget this device") { model.forget(row.ip) }
            }
        }
    }
}

/// Collects the sign-in name (and shutdown options) before opening Terminal.
struct RemoteSheet: View {
    let request: RemoteRequest
    @ObservedObject var model: ScanModel
    @Environment(\.dismiss) private var dismiss
    @State private var user = NSUserName()
    @State private var system = TerminalScript.System.windows
    @State private var delay = 30
    @State private var force = false
    @State private var message = ""

    private var script: String? {
        let name = user.trimmingCharacters(in: .whitespaces)
        guard let action = request.action else { return TerminalScript.ssh(user: name, request.ip) }
        return TerminalScript.power(action, system: system, user: name, request.ip,
                                    delaySeconds: delay, force: force, message: message)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("\(request.action?.rawValue ?? "SSH") · \(request.ip.description)").font(.headline)
            Form {
                TextField("User name", text: $user)
                if let action = request.action {
                    Picker("System", selection: $system) {
                        ForEach(TerminalScript.System.allCases, id: \.self) { Text($0.rawValue).tag($0) }
                    }
                    if action != .abort {
                        TextField("Delay (seconds)", value: $delay, format: .number)
                        TextField("Message", text: $message)
                        if system == .windows {
                            Toggle("Force running programs to close", isOn: $force)
                        }
                    }
                }
            }
            if request.action != nil {
                Text("Runs over SSH, so the other computer needs an SSH server and an administrator account. You sign in inside Terminal.")
                    .font(.callout).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            HStack {
                Spacer()
                Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Open in Terminal") {
                    if let script { model.runInTerminal(script) }
                    dismiss()
                }
                .disabled(script == nil)
            }
        }
        .padding()
        .frame(width: 380)
    }
}

/// Shape differs as well as colour, so it reads without colour vision.
struct PresenceDot: View {
    let presence: Presence

    var body: some View {
        Image(systemName: symbol)
            .foregroundStyle(color)
            .help(presence.label)
            .accessibilityLabel(presence.label)
    }

    private var symbol: String {
        switch presence {
        case .online: return "circle.fill"
        case .silent: return "circle.lefthalf.filled"
        case .offline: return "xmark.circle"
        case .unknown: return "questionmark.circle"
        }
    }

    private var color: Color {
        switch presence {
        case .online: return .green
        case .silent: return .yellow
        case .offline: return .red
        case .unknown: return .secondary
        }
    }
}

struct DetailView: View {
    let row: Row
    @ObservedObject var model: ScanModel

    private var device: Device { row.device }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                Text(device.ip.description).font(.title2.monospacedDigit())
                HStack(spacing: 6) {
                    PresenceDot(presence: row.presence)
                    Text(row.presence.label).foregroundStyle(.secondary)
                }
                Menu("Actions") { RowActions(rows: [row], model: model) }
                    .fixedSize()

                VStack(alignment: .leading, spacing: 6) {
                    TextField("My name for it", text: note(\.name))
                    TextField("Comment", text: note(\.comment), axis: .vertical).lineLimit(1...4)
                    TextField("Link (web, ssh, smb…)", text: note(\.url))
                    if device.mac.isEmpty {
                        TextField("MAC address, for Wake-on-LAN", text: note(\.mac))
                    }
                }
                .textFieldStyle(.roundedBorder)

                Divider()
                field("Name", device.name)
                field("Type (guess)", device.kind)
                field("Model", device.model)
                field("Workgroup", device.workgroup)
                field("MAC address", device.hasPrivateMAC ? "\(row.mac) (private)" : row.mac)
                field("Maker", row.vendor)
                field("IPv6", device.ipv6.joined(separator: "\n"))
                field("Announced over Bonjour", device.announced.joined(separator: ", "))
                field("Last seen", row.lastSeenText)

                if !device.shares.isEmpty {
                    Divider()
                    Text("Shared folders").font(.headline)
                    ForEach(device.shares, id: \.self) { share in
                        if share.type == "Disk" {
                            Button(share.name, systemImage: "folder") { model.openShare(device.ip, share.name) }
                        } else {
                            Label(share.name, systemImage: "printer")
                        }
                    }
                }
                if !device.openPorts.isEmpty {
                    Divider()
                    Text("Open ports").font(.headline)
                    ForEach(device.openPorts.prefix(200), id: \.self) { port in
                        field(String(port), device.services[port] ?? "Open")
                    }
                }
            }
            .padding()
            .frame(maxWidth: .infinity, alignment: .leading)
        }
    }

    private func note(_ key: WritableKeyPath<Note, String>) -> Binding<String> {
        Binding(
            get: { model.library.note(for: device)[keyPath: key] },
            set: {
                var note = model.library.note(for: device)
                note[keyPath: key] = $0
                model.setNote(note, for: device)
            })
    }

    @ViewBuilder
    private func field(_ title: String, _ value: String) -> some View {
        if !value.isEmpty {
            VStack(alignment: .leading, spacing: 2) {
                Text(title).font(.caption).foregroundStyle(.secondary)
                // verbatim: text from the network must not be read as Markdown links.
                Text(verbatim: value).textSelection(.enabled)
            }
        }
    }
}
