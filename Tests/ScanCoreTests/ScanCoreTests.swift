import XCTest
@testable import ScanCore

final class ScanCoreTests: XCTestCase {
    func testSubnetParsing() throws {
        let subnet = try Subnet.parse(" 192.168.50.9/24 ")
        XCTAssertEqual(subnet.description, "192.168.50.0/24")
        XCTAssertEqual(subnet.hosts.count, 254)
        XCTAssertEqual(subnet.hosts.first?.description, "192.168.50.1")
        XCTAssertEqual(subnet.hosts.last?.description, "192.168.50.254")
        XCTAssertEqual(try Subnet.parse("10.0.0.5").hosts.map(\.description), ["10.0.0.5"])
        XCTAssertEqual(try Subnet.parse("10.0.0.4/31").hosts.count, 2)
        XCTAssertThrowsError(try Subnet.parse("10.0.0.0/8"))
        for bad in ["", "10.0.0/24", "10.0.0.256", "10.0.0.1/33", "a.b.c.d", "1.2.3.4/24/1"] {
            XCTAssertThrowsError(try Subnet.parse(bad), bad)
        }
    }

    func testPortParsing() {
        XCTAssertEqual(Ports.parse("80, 22 8000-8002,80"), [22, 80, 8000, 8001, 8002])
        XCTAssertEqual(Ports.parse("65534-65535"), [65534, 65535])
        for bad in ["", "0", "90-80", "70000", "http", "1-"] {
            XCTAssertNil(Ports.parse(bad), bad)
        }
    }

    func testARPParsing() {
        let table = ARP.parse("""
        ? (192.168.50.5) at 00:11:22:3:44:55 on en8 ifscope [ethernet]
        ? (192.168.50.1) at (incomplete) on en8 ifscope [ethernet]
        ? (192.168.50.255) at ff:ff:ff:ff:ff:ff on en8 ifscope [ethernet]
        ? (224.0.0.251) at 1:0:5e:0:0:fb on en8 ifscope permanent [ethernet]
        """)
        XCTAssertEqual(table, [IPv4("192.168.50.5")!: "00:11:22:03:44:55"])
    }

    func testDNSRecordsWithCompression() {
        var packet = DNS.query(DNS.reverseLabels(IPv4("192.168.1.2")!), type: DNS.ptr, id: 7)
        packet[7] = 1  // one answer
        packet[11] = 2  // two additional records
        let target: [UInt8] = [3] + Array("nas".utf8) + [5] + Array("local".utf8) + [0]
        packet += [0xC0, 12, 0, 12, 0, 1, 0, 0, 0, 60, 0, UInt8(target.count)] + target
        let text: [UInt8] = [10] + Array("model=X100".utf8)
        packet += [0xC0, 12, 0, 16, 0, 1, 0, 0, 0, 60, 0, UInt8(text.count)] + text
        let address: [UInt8] = [0xFE, 0x80] + [UInt8](repeating: 0, count: 13) + [1]
        packet += [0xC0, 12, 0, 28, 0, 1, 0, 0, 0, 60, 0, 16] + address
        let records = DNS.records(packet)
        XCTAssertEqual(records.map(\.value), [.ptr(["nas", "local"]), .txt(["model=X100"]), .aaaa("fe80::1")])
        XCTAssertEqual(MDNS.model(in: records), "X100")
        // Truncated and self-referencing packets must not crash or loop.
        for length in 0..<packet.count { _ = DNS.records(Array(packet.prefix(length))) }
        XCTAssertEqual(DNS.records([0, 7, 0, 0, 0, 1, 0, 1, 0, 0, 0, 0, 0xC0, 12]), [])
    }

    func testNetBIOSResponse() {
        var packet = [UInt8](repeating: 0, count: 56)
        packet.append(2)
        packet += Array("DESKTOP        ".utf8) + [0, 0x04, 0]
        packet += Array("WORKGROUP      ".utf8) + [0, 0x84, 0]
        packet += [0x00, 0x11, 0x22, 0x33, 0x44, 0x55]
        XCTAssertEqual(NetBIOS.parse(packet),
                       NetBIOSInfo(name: "DESKTOP", workgroup: "WORKGROUP", mac: "00:11:22:33:44:55"))
        XCTAssertNil(NetBIOS.parse(Array(packet.prefix(60))))
    }

    func testBannerSummaryAndGuess() {
        let page = "HTTP/1.0 200 OK\r\nServer: nginx\r\n\r\n<html><title>Freestyle 3 WebUI</title>"
        XCTAssertEqual(Banners.summarize(page), "Freestyle 3 WebUI · nginx")
        XCTAssertEqual(Banners.summarize("HTTP/1.1 403 Forbidden\r\n\r\n"), "HTTP/1.1 403 Forbidden")
        var device = Device(ip: IPv4("10.0.0.2")!)
        device.openPorts = [21, 80]
        device.services = [80: "Freestyle 3 WebUI"]
        XCTAssertEqual(Classifier.guess(device), "Xbox 360 (FreeStyle Dash)")
    }

    func testCSVNeutralisesFormulasAndQuotes() {
        XCTAssertEqual(CSV.cell("=HYPERLINK(\"x\")"), "\"'=HYPERLINK(\"\"x\"\")\"")
        XCTAssertEqual(sanitize("a\u{1B}[31m\u{202E}b"), "a[31mb")
        let row = ExportRow(device: Device(ip: IPv4("10.0.0.2")!), note: Note(comment: "a;b"))
        let lines = CSV.export([row], separator: ";").components(separatedBy: "\r\n")
        XCTAssertTrue(lines[0].hasPrefix("Status;IP;Name"))
        XCTAssertTrue(lines[1].contains("\"a;b\""))
    }

    func testSearchSyntax() {
        let query = SearchQuery("web \"free style\" -mac")
        XCTAssertEqual(query.include, ["web", "free style"])
        XCTAssertEqual(query.exclude, ["mac"])
        XCTAssertTrue(query.matches(["Web device", "Free Style 3"]))
        XCTAssertFalse(query.matches(["Web device", "Free Style", "Mac"]))
        XCTAssertTrue(SearchQuery("192.168").matches(["192.168.50.5"]))
        XCTAssertTrue(SearchQuery("").matches([]))
    }

    func testLibraryNotesAndHistory() throws {
        var library = Library()
        var device = Device(ip: IPv4("10.0.0.2")!)
        library.setNote(Note(name: "Console"), for: device)
        XCTAssertEqual(library.note(for: device).name, "Console")
        device.mac = "00:11:22:33:44:55"  // a MAC learned later still finds the note
        XCTAssertEqual(library.note(for: device).name, "Console")
        library.setNote(Note(name: "Xbox"), for: device)
        var moved = Device(ip: IPv4("10.0.0.9")!)
        moved.mac = device.mac
        XCTAssertEqual(library.note(for: moved).name, "Xbox")

        library.remember([device], at: Date(timeIntervalSince1970: 100))
        let subnet = try Subnet.parse("10.0.0.0/24")
        XCTAssertEqual(library.missing(from: [], among: Set(subnet.hosts)).map(\.0), [device.ip])
        XCTAssertTrue(library.missing(from: [device.ip], among: Set(subnet.hosts)).isEmpty)
        XCTAssertTrue(library.missing(from: [], among: Set(try Subnet.parse("10.0.1.0/24").hosts)).isEmpty)
        let copy = try JSONDecoder().decode(Library.self, from: JSONEncoder().encode(library))
        XCTAssertEqual(copy, library)
        library.forget(device.ip)
        XCTAssertTrue(library.missing(from: [], among: Set(subnet.hosts)).isEmpty)
    }

    func testVendorLookup() {
        let vendors = Vendors(csv: """
        Registry,Assignment,Organization Name,Organization Address
        MA-L,001122,"Example, Inc.","1 Road
        Town"
        MA-S,001122334,Small Block Co,Elsewhere
        """)
        XCTAssertEqual(vendors.count, 2)
        XCTAssertEqual(vendors.name(for: "00:11:22:aa:bb:cc"), "Example, Inc.")
        XCTAssertEqual(vendors.name(for: "00:11:22:33:44:55"), "Small Block Co")
        XCTAssertEqual(vendors.name(for: "ff:ff:ff:00:00:00"), "")
    }

    func testTargetRanges() throws {
        XCTAssertEqual(try Targets.parse("10.0.0.1-3").map(\.description), ["10.0.0.1", "10.0.0.2", "10.0.0.3"])
        XCTAssertEqual(try Targets.parse("10.0.0.254 - 10.0.1.1").count, 4)
        XCTAssertEqual(try Targets.parse("192.168.1.0/24, 192.168.1.5; 10.0.0.1").count, 255)
        for bad in ["", "10.0.0.5-2", "10.0.0.1-300", "10.0.0.1-2-3", "host"] {
            XCTAssertThrowsError(try Targets.parse(bad), bad)
        }
        XCTAssertThrowsError(try Targets.parse("10.0.0.0-10.2.0.0"))
        XCTAssertThrowsError(try Targets.parse("10.0.0.0/16, 10.1.0.0/16"))
    }

    func testWakeOnLANPacket() {
        let packet = WakeOnLAN.packet(for: "00-11-22-33-44-55")
        XCTAssertEqual(packet?.count, 102)
        XCTAssertEqual(Array(packet?.prefix(12) ?? []), [255, 255, 255, 255, 255, 255, 0, 17, 34, 51, 68, 85])
        XCTAssertEqual(WakeOnLAN.bytes(of: "001122334455"), WakeOnLAN.bytes(of: "0:11:22:33:44:55"))
        for bad in ["", "00:11:22:33:44", "zz:11:22:33:44:55", "00112233445566"] {
            XCTAssertNil(WakeOnLAN.packet(for: bad), bad)
        }
    }

    func testShareListing() {
        let output = """
        Share                                           Type    Comments
        -------------------------------
        Public Files                                    Disk
        C$                                              Disk    Default share
        IPC$                                            Pipe    Remote IPC
        Office                                          Printer Laser

        4 shares listed
        """
        XCTAssertEqual(Shares.parse(output),
                       [Share(name: "Public Files", type: "Disk"), Share(name: "Office", type: "Printer")])
    }

    func testTerminalScriptsRejectInjection() {
        let ip = IPv4("10.0.0.2")!
        for bad in ["", "-oProxyCommand=x", "a b", "a;rm", "a'b", "$(id)"] {
            XCTAssertNil(TerminalScript.ssh(user: bad, ip), bad)
            XCTAssertNil(TerminalScript.power(.shutDown, system: .windows, user: bad, ip), bad)
        }
        let script = TerminalScript.power(.restart, system: .windows, user: "admin", ip,
                                          force: true, message: "Bye'; rm -rf ~ \"$HOME\"")!
        XCTAssertTrue(script.contains(#"ssh -t 'admin@10.0.0.2' 'shutdown /r /t 30 /f /c "Bye rm -rf  HOME"'"#))
        XCTAssertTrue(script.contains("read answer || exit 1"))
        let unix = TerminalScript.power(.shutDown, system: .unix, user: "pi", ip, delaySeconds: 0)!
        XCTAssertTrue(unix.contains("'sudo shutdown -h now'"))
    }

    func testXMLAndHTMLExport() {
        var device = Device(ip: IPv4("10.0.0.2")!)
        device.name = "<script>&\u{1}"
        let rows = [ExportRow(device: device, note: Note(name: "NAS", mac: "00:11:22:33:44:55"))]
        XCTAssertFalse(HTMLExport.export(rows).contains("<script>"))
        let xml = Data(XMLList.export(rows).utf8)
        XCTAssertEqual(XMLList.favorites(from: xml),
                       [Favorite(ip: "10.0.0.2", mac: "00:11:22:33:44:55", name: "NAS")])
        XCTAssertEqual(XMLList.favorites(from: Data("not xml".utf8)), [])
    }

    func testOlderSavedDataStillLoads() throws {
        let old = #"{"notes":{"10.0.0.2":{"name":"Xbox","comment":"c","url":""}},"known":{}}"#
        let library = try JSONDecoder().decode(Library.self, from: Data(old.utf8))
        XCTAssertEqual(library.note(for: Device(ip: IPv4("10.0.0.2")!)).name, "Xbox")
        XCTAssertTrue(library.favorites.isEmpty)
    }

    func testARPRouteMessages() {
        var message = [UInt8](repeating: 0, count: 92)
        message += [16, UInt8(AF_INET), 0, 0, 192, 168, 1, 7] + [UInt8](repeating: 0, count: 8)
        message += [20, UInt8(AF_LINK), 0, 0, 6, 3, 6, 0] + Array("en0".utf8) + [0, 17, 34, 51, 68, 85, 0, 0, 0]
        message[0] = UInt8(message.count)
        XCTAssertEqual(ARP.parse(routeMessages: message), [IPv4("192.168.1.7")!: "00:11:22:33:44:55"])
        for length in 0..<message.count { _ = ARP.parse(routeMessages: Array(message.prefix(length))) }
    }

    func testNmapCommandLine() throws {
        XCTAssertEqual(try NmapCommand.arguments(from: #"nmap -sV --script "default or safe" 10.0.0.1"#),
                       ["-sV", "--script", "default or safe", "10.0.0.1"])
        XCTAssertThrowsError(try NmapCommand.arguments(from: "rm -rf /"))
        XCTAssertThrowsError(try NmapCommand.arguments(from: "nmap -oX out.xml 10.0.0.1"))
        XCTAssertThrowsError(try NmapCommand.arguments(from: "nmap 'open"))
        for root in [["-sS"], ["-sU"], ["-O"], ["--traceroute"], ["-PE"], ["-sSV"]] {
            XCTAssertTrue(NmapCommand.needsRoot(root), "\(root)")
        }
        for user in [["-sV"], ["-sn"], ["-sT"], ["-sC"], ["-A"], ["--script", "safe"], ["-Pn"], ["-PS80"]] {
            XCTAssertFalse(NmapCommand.needsRoot(user), "\(user)")
        }
        let line = NmapCommand.display(["--script", "default or (discovery and safe)", "10.0.0.1"])
        XCTAssertEqual(try NmapCommand.arguments(from: line), ["--script", "default or (discovery and safe)", "10.0.0.1"])
        XCTAssertEqual(NmapProfile.builtIn.count, 10)
    }

    func testRootScriptQuotesEverything() throws {
        func make(_ administrator: Bool) -> String {
            NmapCommand.terminalScript(nmap: "/opt/homebrew/bin/nmap", arguments: ["-sS", "a'; touch /tmp/x; '"],
                                       xml: "/tmp/A B/s.xml", text: "/tmp/A B/s.nmap", status: "/tmp/A B/s.status",
                                       administrator: administrator)
        }
        let script = make(true)
        XCTAssertTrue(script.contains("\nsudo '/opt/homebrew/bin/nmap'"))
        XCTAssertFalse(make(false).contains("sudo"))
        XCTAssertTrue(script.contains(#"'a'\''; touch /tmp/x; '\''' '-oX' '/tmp/A B/s.xml'"#))
        let check = Process()
        check.executableURL = URL(fileURLWithPath: "/bin/sh")
        check.arguments = ["-n", "-c", script]
        try check.run()
        check.waitUntilExit()
        XCTAssertEqual(check.terminationStatus, 0, "script must be valid shell")
    }

    private func nmapXML(_ ports: String) -> Data {
        Data("""
        <?xml version="1.0"?><!DOCTYPE nmaprun><nmaprun args="nmap x" start="100">
        <hosthint><status state="up"/><address addr="10.0.0.2" addrtype="ipv4"/></hosthint>
        <host><status state="up"/><address addr="10.0.0.2" addrtype="ipv4"/>
        <address addr="00:11:22:33:44:55" addrtype="mac" vendor="Acme"/>
        <hostnames><hostname name="nas.local"/></hostnames><ports>\(ports)</ports>
        <os><osmatch name="Linux 6" accuracy="97"/></os>
        <trace><hop ttl="1" ipaddr="10.0.0.1" rtt="0.5"/><hop ttl="2" ipaddr="10.0.0.2" rtt="0.9"/></trace></host>
        <runstats><finished summary="done"/></runstats></nmaprun>
        """.utf8)
    }

    func testNmapXMLCompareAndTopology() throws {
        let ssh = #"<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="9"/><script id="k" output="a&#xa;b"/></port>"#
        let web = #"<port protocol="tcp" portid="80"><state state="open"/><service name="http"/></port>"#
        let old = try XCTUnwrap(NmapRun.parse(nmapXML(ssh)))
        XCTAssertEqual(old.hosts.count, 1)
        XCTAssertTrue(old.finished)
        let host = old.hosts[0]
        XCTAssertEqual(host.vendor, "Acme")
        XCTAssertEqual(host.title, "nas.local (10.0.0.2)")
        XCTAssertEqual(host.ports[0].versionText, "OpenSSH 9")
        XCTAssertEqual(host.ports[0].scripts[0].output, "a\nb")
        XCTAssertEqual(host.osMatches, ["Linux 6 (97%)"])

        let new = try XCTUnwrap(NmapRun.parse(nmapXML(web)))
        let diff = NmapDiff.compare(old, new)
        XCTAssertTrue(diff.contains { $0.hasPrefix("+    tcp/80 open") })
        XCTAssertTrue(diff.contains { $0.hasPrefix("-    tcp/22 no longer open") })
        XCTAssertEqual(NmapDiff.compare(old, old), [])

        let nodes = Topology.layout(new.hosts)
        XCTAssertEqual(nodes.map(\.id), ["localhost", "10.0.0.1", "10.0.0.2"])
        XCTAssertEqual(nodes.map(\.depth), [0, 1, 2])
        XCTAssertEqual(nodes[2].openPorts, 1)
        XCTAssertNil(NmapRun.parse(Data("<html/>".utf8)))
        var run = NmapRun()
        run.command = "/opt/homebrew/bin/nmap -sn 10.0.0.1 -oX /a b/c.xml -oN /a b/c.nmap"
        XCTAssertEqual(run.shortCommand, "nmap -sn 10.0.0.1")
    }

    func testLoopbackPortProbe() throws {
        let fd = socket(AF_INET, SOCK_STREAM, 0)
        defer { close(fd) }
        var address = sockaddr_in()
        address.sin_family = sa_family_t(AF_INET)
        address.sin_addr.s_addr = IPv4("127.0.0.1")!.raw.bigEndian
        var length = socklen_t(MemoryLayout<sockaddr_in>.size)
        withUnsafeMutablePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                XCTAssertEqual(Darwin.bind(fd, $0, length), 0)
                XCTAssertEqual(listen(fd, 4), 0)
                XCTAssertEqual(getsockname(fd, $0, &length), 0)
            }
        }
        let port = UInt16(bigEndian: address.sin_port)
        let result = probePorts(IPv4("127.0.0.1")!, ports: [port], timeoutMs: 1000, isCancelled: { false })
        XCTAssertEqual(result.open, [port])
    }
}
