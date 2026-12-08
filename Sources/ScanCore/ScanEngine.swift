import Darwin
import Foundation

public struct ScanOptions: Sendable {
    public var hosts: [IPv4]
    public var ports: [UInt16]
    public var timeoutMs: Int
    public var identify: Bool
    public var pingAttempts = 2
    /// Most addresses probed at the same time.
    public var parallel = 48

    public init(hosts: [IPv4], ports: [UInt16] = Ports.common, timeoutMs: Int = 1000, identify: Bool = true) {
        self.hosts = hosts
        self.ports = ports
        self.timeoutMs = timeoutMs
        self.identify = identify
    }

    public init(subnet: Subnet, ports: [UInt16] = Ports.common) {
        self.init(hosts: subnet.hosts, ports: ports)
    }
}

public enum ScanEvent: Sendable {
    /// A new device, or an update to one already reported.
    case device(Device)
    case progress(done: Int, total: Int)
    case finished(accessLooksBlocked: Bool)
}

public enum ScanEngine {
    private final class State: @unchecked Sendable {
        let lock = NSLock()
        var found: [IPv4: Device] = [:]
        var done = 0
        var attempts = 0
        var blocked = 0
        func locked<T>(_ body: () -> T) -> T { lock.lock(); defer { lock.unlock() }; return body() }
    }

    /// Ending iteration of the stream (for example by cancelling the task) stops the scan.
    public static func scan(_ options: ScanOptions) -> AsyncStream<ScanEvent> {
        AsyncStream { continuation in
            let queue = OperationQueue()
            queue.qualityOfService = .userInitiated
            queue.maxConcurrentOperationCount = min(max(1, options.parallel), concurrency(portCount: options.ports.count))
            let cancelled = Flag()
            continuation.onTermination = { _ in
                cancelled.set()
                queue.cancelAllOperations()
            }
            DispatchQueue.global(qos: .userInitiated).async {
                run(options, queue: queue, cancelled: cancelled, emit: { continuation.yield($0) })
                continuation.finish()
            }
        }
    }

    private final class Flag: @unchecked Sendable {
        private let lock = NSLock()
        private var value = false
        func set() { lock.lock(); value = true; lock.unlock() }
        var isSet: Bool { lock.lock(); defer { lock.unlock() }; return value }
    }

    /// Apps start with a limit of 256 open files, too few for parallel port probes.
    private static func concurrency(portCount: Int) -> Int {
        var limit = rlimit()
        getrlimit(RLIMIT_NOFILE, &limit)
        if limit.rlim_cur < 8192 {
            limit.rlim_cur = min(8192, limit.rlim_max)
            setrlimit(RLIMIT_NOFILE, &limit)
            getrlimit(RLIMIT_NOFILE, &limit)
        }
        let perHost = min(portCount, 128) + 4
        let available = max(64, Int(min(limit.rlim_cur, 8192)) - 128)
        return max(1, min(64, available / perHost))
    }

    private static func run(_ options: ScanOptions, queue: OperationQueue, cancelled: Flag,
                            emit: @escaping @Sendable (ScanEvent) -> Void) {
        let hosts = options.hosts
        let wantedHosts = Set(hosts)
        let own = Set(NetworkInterface.current().map(\.address))
        let state = State()
        emit(.progress(done: 0, total: hosts.count))

        for ip in hosts {
            queue.addOperation {
                if cancelled.isSet { return }
                let pingTime = ping(ip, timeoutMs: options.timeoutMs, attempts: max(1, options.pingAttempts))
                // For long port lists, first find out whether anything is there at all.
                let isLong = options.ports.count > 256
                var result = probePorts(ip, ports: isLong ? Ports.common : options.ports,
                                        timeoutMs: options.timeoutMs, isCancelled: { cancelled.isSet })
                if isLong {
                    let wanted = Set(options.ports)
                    result.open.removeAll { !wanted.contains($0) }
                    if pingTime != nil || result.firstReply != nil || own.contains(ip) {
                        let rest = options.ports.filter { !Ports.common.contains($0) }
                        let more = probePorts(ip, ports: rest, timeoutMs: options.timeoutMs,
                                              isCancelled: { cancelled.isSet })
                        result.open = (result.open + more.open).sorted()
                    }
                }
                state.locked {
                    state.attempts += result.attempts
                    state.blocked += result.blocked
                }
                // A refused connection also proves that something is there.
                if !cancelled.isSet && (pingTime != nil || result.firstReply != nil || own.contains(ip)) {
                    var device = Device(ip: ip)
                    device.isThisMac = own.contains(ip)
                    device.repliedToPing = pingTime != nil
                    device.latencyMs = pingTime ?? result.firstReply
                    device.openPorts = result.open
                    device.kind = Classifier.guess(device)
                    state.locked { state.found[ip] = device }
                    emit(.device(device))
                    describe(&device, options: options, cancelled: cancelled)
                    state.locked { state.found[ip] = device }
                    emit(.device(device))
                }
                let done = state.locked { state.done += 1; return state.done }
                emit(.progress(done: done, total: hosts.count))
            }
        }
        queue.waitUntilAllOperationsAreFinished()
        if cancelled.isSet { return }

        // The ARP table adds MAC addresses, and reveals hosts that ignore ping and every port.
        let table = ARP.read()
        for (ip, mac) in table where wantedHosts.contains(ip) {
            queue.addOperation {
                if cancelled.isSet { return }
                var device = state.locked { state.found[ip] }
                let isNew = device == nil
                var updated = device ?? Device(ip: ip)
                updated.mac = mac
                if isNew { describe(&updated, options: options, cancelled: cancelled) }
                device = updated
                state.locked { state.found[ip] = updated }
                emit(.device(updated))
            }
        }
        queue.waitUntilAllOperationsAreFinished()

        let nothingElse = state.locked { state.found.values.allSatisfy(\.isThisMac) }
        let mostlyBlocked = state.locked { state.attempts > 0 && state.blocked * 10 > state.attempts * 9 }
        emit(.finished(accessLooksBlocked: nothingElse && mostlyBlocked))
    }

    private static func describe(_ device: inout Device, options: ScanOptions, cancelled: Flag) {
        if cancelled.isSet { return }
        let ip = device.ip
        device.name = Names.reverseDNS(ip)
        let announced = MDNS.inspect(ip, isCancelled: { cancelled.isSet })
        if device.name.isEmpty { device.name = announced.hostName }
        device.model = announced.model
        device.announced = announced.services
        device.ipv6 = announced.ipv6
        if device.isThisMac {
            device.model = ThisMac.model
            device.ipv6 = ThisMac.ipv6(besides: ip)
        }
        let sharesFiles = device.openPorts.contains(139) || device.openPorts.contains(445)
        if !cancelled.isSet && (sharesFiles || device.name.isEmpty), let smb = NetBIOS.lookup(ip) {
            if device.name.isEmpty { device.name = smb.name }
            device.workgroup = smb.workgroup
            if device.mac.isEmpty { device.mac = smb.mac }
        }
        if !cancelled.isSet && device.openPorts.contains(445) { device.shares = Shares.list(ip) }
        if options.identify {
            for port in device.openPorts.prefix(24) where !cancelled.isSet {
                if let banner = Banners.read(ip, port: port) { device.services[port] = banner }
            }
        }
        device.kind = Classifier.guess(device)
    }
}
