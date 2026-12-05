import Darwin
import Foundation
import Network
import NetworkExtension
import os.log

private let neLog = OSLog(subsystem: "yuguorui.RforApp.RforExtension", category: "proxy")

private func resolveSourceApp(flow: NEAppProxyFlow) -> (signingId: String, exePath: String) {
    let signingId = flow.metaData.sourceAppSigningIdentifier
    var exePath = ""
    if let tokenData = flow.metaData.sourceAppAuditToken,
       tokenData.count >= MemoryLayout<audit_token_t>.size {
        var token = audit_token_t()
        _ = withUnsafeMutableBytes(of: &token) { dst in
            tokenData.copyBytes(to: dst, count: MemoryLayout<audit_token_t>.size)
        }
        // On Darwin (bsm/libbsm.h), audit_token_t.val[5] is the process PID.
        let pid = pid_t(bitPattern: token.val.5)
        if pid > 0 {
            var pathBuf = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
            let len = proc_pidpath(pid, &pathBuf, UInt32(pathBuf.count))
            if len > 0 {
                exePath = String(cString: pathBuf)
            }
        }
    }
    return (signingId, exePath)
}

private func makeNetworkRule(cidr: String, proto: NENetworkRule.`Protocol`) -> NENetworkRule? {
    let parts = cidr.split(separator: "/", maxSplits: 1)
    guard parts.count == 2, let prefix = Int(parts[1]) else { return nil }
    let ip = String(parts[0])
    let endpoint = NWHostEndpoint(hostname: ip, port: "0")
    return NENetworkRule(
        remoteNetwork: endpoint,
        remotePrefix: prefix,
        localNetwork: nil,
        localPrefix: 0,
        protocol: proto,
        direction: .outbound
    )
}

// MARK: - TCP Flow Bridge

private final class TcpFlowBridge {
    private let flow: NEAppProxyTCPFlow
    private let srcIp: String
    private let srcPort: UInt16
    private let dstIp: String
    private let dstPort: UInt16
    private let remoteHostname: String?
    private let signingId: String
    private let exePath: String
    private let queue = DispatchQueue(label: "yuguorui.rfor.tcp-flow")

    private var handle: UInt64 = 0
    private var isWriting = false
    private var writeDonePending = false
    private var isReading = false
    private var readRequested = false
    private var rustWriteEof = false
    private var writeSideClosed = false
    private var rustClosed = false
    private var rustCloseCode: Int32 = 0
    private var flowClosed = false

    init(
        flow: NEAppProxyTCPFlow,
        srcIp: String,
        srcPort: UInt16,
        dstIp: String,
        dstPort: UInt16,
        remoteHostname: String?,
        signingId: String,
        exePath: String
    ) {
        self.flow = flow
        self.srcIp = srcIp
        self.srcPort = srcPort
        self.dstIp = dstIp
        self.dstPort = dstPort
        self.remoteHostname = remoteHostname
        self.signingId = signingId
        self.exePath = exePath
    }

    func start() {
        flow.open(withLocalEndpoint: nil) { error in
            if let error = error {
                os_log("TCP flow open failed %{public}@:%u: %{public}@", log: neLog, type: .error, self.dstIp, self.dstPort, error.localizedDescription)
                self.flow.closeReadWithError(error)
                self.flow.closeWriteWithError(error)
                return
            }

            let ctx = Unmanaged.passRetained(self).toOpaque()
            let opened: UInt64 = self.srcIp.withCString { srcPtr in
                self.dstIp.withCString { dstPtr in
                    self.signingId.withCString { sigPtr in
                        self.exePath.withCString { exePtr in
                            if let host = self.remoteHostname, !host.isEmpty {
                                return host.withCString { hostPtr in
                                    rfor_ne_tcp_open(srcPtr, self.srcPort, dstPtr, self.dstPort, hostPtr, sigPtr, exePtr, ctx, tcpWriteCallback, tcpReadCallback, tcpCloseCallback)
                                }
                            } else {
                                return rfor_ne_tcp_open(srcPtr, self.srcPort, dstPtr, self.dstPort, nil, sigPtr, exePtr, ctx, tcpWriteCallback, tcpReadCallback, tcpCloseCallback)
                            }
                        }
                    }
                }
            }

            if opened == 0 {
                Unmanaged<TcpFlowBridge>.fromOpaque(ctx).release()
                let err = NSError(domain: NSPOSIXErrorDomain, code: Int(ECONNRESET), userInfo: [NSLocalizedDescriptionKey: "rfor_ne_tcp_open failed"])
                self.flow.closeReadWithError(err)
                self.flow.closeWriteWithError(err)
                return
            }

            self.queue.async {
                if self.flowClosed {
                    if !self.rustClosed {
                        rfor_ne_tcp_close(opened, true)
                    }
                    return
                }
                self.handle = opened
                if self.writeDonePending {
                    self.writeDonePending = false
                    rfor_ne_tcp_write_done(opened)
                }
                if self.readRequested {
                    self.readRequested = false
                    self.readNextChunk()
                }
            }
        }
    }

    private func readNextChunk() {
        if flowClosed || isReading || handle == 0 { return }
        isReading = true
        flow.readData { [weak self] data, error in
            guard let self = self else { return }
            self.queue.async {
                self.isReading = false
                let h = self.handle
                if h == 0 || self.flowClosed { return }
                if let error = error {
                    os_log("TCP readData error %{public}@:%u: %{public}@", log: neLog, type: .debug, self.dstIp, self.dstPort, error.localizedDescription)
                    rfor_ne_tcp_close(h, true)
                    return
                }
                guard let data = data, !data.isEmpty else {
                    rfor_ne_tcp_close(h, false)
                    return
                }
                _ = data.withUnsafeBytes { rawBuf -> Int32 in
                    guard let base = rawBuf.bindMemory(to: UInt8.self).baseAddress else { return 0 }
                    return rfor_ne_tcp_push(h, base, data.count)
                }
                if self.readRequested {
                    self.readRequested = false
                    self.readNextChunk()
                }
            }
        }
    }

    func requestRead() {
        queue.async {
            guard !self.flowClosed else { return }
            if self.handle == 0 || self.isReading {
                self.readRequested = true
                return
            }
            self.readNextChunk()
        }
    }

    func writeChunk(_ data: Data) {
        queue.async {
            if self.flowClosed || self.writeSideClosed { return }
            self.isWriting = true
            // Capture `self` strongly during the single in-flight `flow.write`: if Rust calls
            // `close_cb` (releasing its retained ctx) before the write finishes, `self`
            // MUST remain alive to finish and call `closeFlow`.
            self.flow.write(data) { error in
                self.queue.async {
                    self.isWriting = false
                    if let error = error {
                        os_log("TCP flow write error %{public}@:%u: %{public}@", log: neLog, type: .debug, self.dstIp, self.dstPort, error.localizedDescription)
                        if self.handle != 0 {
                            rfor_ne_tcp_close(self.handle, true)
                        }
                        self.closeFlow(error: error)
                        return
                    }
                    if self.handle != 0 {
                        rfor_ne_tcp_write_done(self.handle)
                    } else {
                        self.writeDonePending = true
                    }
                    self.finishIfDrained()
                }
            }
        }
    }

    func finishWritesFromRust() {
        queue.async {
            self.rustWriteEof = true
            self.finishIfDrained()
        }
    }

    func finishFromRust(code: Int32) {
        queue.async {
            self.rustClosed = true
            self.rustCloseCode = code
            self.finishIfDrained()
        }
    }

    private func finishIfDrained() {
        if flowClosed || isWriting { return }
        if rustClosed {
            let err: Error? = rustCloseCode == 0
                ? nil
                : NSError(domain: NSPOSIXErrorDomain, code: Int(ECONNRESET), userInfo: nil)
            closeFlow(error: err)
            return
        }
        if rustWriteEof && !writeSideClosed {
            writeSideClosed = true
            flow.closeWriteWithError(nil)
        }
    }

    private func closeFlow(error: Error?) {
        if flowClosed { return }
        flowClosed = true
        flow.closeReadWithError(error)
        if !writeSideClosed || error != nil {
            writeSideClosed = true
            flow.closeWriteWithError(error)
        }
    }
}

private let tcpWriteCallback: rfor_ne_tcp_write_cb = { ctx, dataPtr, len in
    guard let ctx = ctx else { return }
    let bridge = Unmanaged<TcpFlowBridge>.fromOpaque(ctx).takeUnretainedValue()
    if dataPtr == nil || len == 0 {
        bridge.finishWritesFromRust()
        return
    }
    let data = Data(bytes: dataPtr!, count: len)
    bridge.writeChunk(data)
}

private let tcpReadCallback: rfor_ne_tcp_read_cb = { ctx in
    guard let ctx = ctx else { return }
    let bridge = Unmanaged<TcpFlowBridge>.fromOpaque(ctx).takeUnretainedValue()
    bridge.requestRead()
}

private let tcpCloseCallback: rfor_ne_tcp_close_cb = { ctx, errCode in
    guard let ctx = ctx else { return }
    let bridge = Unmanaged<TcpFlowBridge>.fromOpaque(ctx).takeRetainedValue()
    bridge.finishFromRust(code: errCode)
}

// MARK: - UDP Flow Bridge

private final class UdpFlowBridge {
    private let flow: NEAppProxyUDPFlow
    private let srcIp: String
    private let srcPort: UInt16
    private let signingId: String
    private let exePath: String
    private let queue = DispatchQueue(label: "yuguorui.rfor.udp-flow")
    private var handle: UInt64 = 0
    private var readStopped = false
    private var flowClosed = false
    private var isWriting = false
    private var writeDonePending = false
    private var rustClosed = false
    private var rustCloseCode: Int32 = 0
    private var readError: Error? = nil

    init(flow: NEAppProxyUDPFlow, srcIp: String, srcPort: UInt16, signingId: String, exePath: String) {
        self.flow = flow
        self.srcIp = srcIp
        self.srcPort = srcPort
        self.signingId = signingId
        self.exePath = exePath
    }

    func start() {
        flow.open(withLocalEndpoint: flow.localEndpoint as? NWHostEndpoint) { error in
            if let error = error {
                os_log("UDP flow open failed: %{public}@", log: neLog, type: .error, error.localizedDescription)
                self.closeFlow(error: error)
                return
            }

            let ctx = Unmanaged.passRetained(self).toOpaque()
            let opened: UInt64 = self.srcIp.withCString { srcPtr in
                self.signingId.withCString { sigPtr in
                    self.exePath.withCString { exePtr in
                        rfor_ne_udp_open(srcPtr, self.srcPort, sigPtr, exePtr, ctx, udpRecvCallback, udpCloseCallback)
                    }
                }
            }
            if opened == 0 {
                Unmanaged<UdpFlowBridge>.fromOpaque(ctx).release()
                self.closeFlow(error: nil)
                return
            }

            self.queue.async {
                if self.flowClosed {
                    if !self.rustClosed {
                        rfor_ne_udp_close(opened)
                    }
                    return
                }
                self.handle = opened
                if self.writeDonePending {
                    self.writeDonePending = false
                    rfor_ne_udp_write_done(opened)
                }
                self.readNextDatagrams()
            }
        }
    }

    private func readNextDatagrams() {
        if readStopped || flowClosed || handle == 0 { return }
        flow.readDatagrams { [weak self] datagrams, endpoints, error in
            guard let self = self else { return }
            self.queue.async {
                let h = self.handle
                if h == 0 || self.readStopped || self.flowClosed { return }
                if let error = error {
                    os_log("UDP readDatagrams error: %{public}@", log: neLog, type: .debug, error.localizedDescription)
                    self.readStopped = true
                    self.readError = error
                    self.handle = 0
                    rfor_ne_udp_close(h)
                    return
                }
                guard let datagrams = datagrams, let endpoints = endpoints, !datagrams.isEmpty else {
                    self.readStopped = true
                    self.handle = 0
                    rfor_ne_udp_close(h)
                    return
                }
                for (data, ep) in zip(datagrams, endpoints) {
                    guard let hostEp = ep as? NWHostEndpoint,
                          let port = UInt16(hostEp.port) else {
                        continue
                    }
                    let ip = hostEp.hostname
                    data.withUnsafeBytes { rawBuf in
                        guard let base = rawBuf.bindMemory(to: UInt8.self).baseAddress else { return }
                        ip.withCString { ipPtr in
                            _ = rfor_ne_udp_send(h, ipPtr, port, base, data.count)
                        }
                    }
                }
                self.readNextDatagrams()
            }
        }
    }

    func writeReplyBatch(datas: [Data], endpoints: [NWHostEndpoint]) {
        queue.async {
            if self.flowClosed || self.readStopped || datas.isEmpty {
                self.signalWriteDone()
                return
            }
            self.isWriting = true
            // Capture `self` strongly while `writeDatagrams` is in flight so the batch
            // finishes and final flow close runs even if Rust releases `ctx` concurrently.
            self.flow.writeDatagrams(datas, sentBy: endpoints) { error in
                self.queue.async {
                    self.isWriting = false
                    if let error = error {
                        os_log("UDP writeDatagrams error: %{public}@", log: neLog, type: .debug, error.localizedDescription)
                    }
                    if self.rustClosed {
                        self.finishClosedFlow()
                        return
                    }
                    self.signalWriteDone()
                }
            }
        }
    }

    private func signalWriteDone() {
        if flowClosed || rustClosed { return }
        if handle != 0 {
            rfor_ne_udp_write_done(handle)
        } else {
            writeDonePending = true
        }
    }

    func finishFromRust(code: Int32) {
        queue.async {
            self.readStopped = true
            self.handle = 0
            self.rustClosed = true
            self.rustCloseCode = code
            if !self.isWriting {
                self.finishClosedFlow()
            }
        }
    }

    private func finishClosedFlow() {
        let err: Error? = rustCloseCode == 0
            ? readError
            : NSError(domain: NSPOSIXErrorDomain, code: Int(rustCloseCode), userInfo: nil)
        closeFlow(error: err)
    }

    private func closeFlow(error: Error?) {
        if flowClosed { return }
        flowClosed = true
        readStopped = true
        flow.closeReadWithError(error)
        flow.closeWriteWithError(error)
    }
}

private let udpRecvCallback: rfor_ne_udp_recv_cb = { ctx, itemsPtr, count in
    guard let ctx = ctx, let itemsPtr = itemsPtr, count > 0 else { return }
    let bridge = Unmanaged<UdpFlowBridge>.fromOpaque(ctx).takeUnretainedValue()
    var datas: [Data] = []
    var endpoints: [NWHostEndpoint] = []
    datas.reserveCapacity(count)
    endpoints.reserveCapacity(count)
    for idx in 0..<count {
        let item = itemsPtr[idx]
        guard let dataPtr = item.data, let ipPtr = item.remote_ip, item.len > 0 else { continue }
        datas.append(Data(bytes: dataPtr, count: item.len))
        endpoints.append(NWHostEndpoint(hostname: String(cString: ipPtr), port: String(item.remote_port)))
    }
    bridge.writeReplyBatch(datas: datas, endpoints: endpoints)
}

private let udpCloseCallback: rfor_ne_udp_close_cb = { ctx, errCode in
    guard let ctx = ctx else { return }
    let bridge = Unmanaged<UdpFlowBridge>.fromOpaque(ctx).takeRetainedValue()
    bridge.finishFromRust(code: errCode)
}

// MARK: - NETransparentProxyProvider

final class TransparentProxyProvider: NETransparentProxyProvider {
    private let settingsLock = NSLock()
    private var appliedUdpEnabled: Bool = false
    private var appliedExcludedCidrs: [String] = []

    /// Extension-controlled private log file path:
    /// - Validated `/Users/<user>/Library/Logs/rfor/rfor-ne.log` (`0700` dir, `0600` file owned
    ///   by `<user>`, opened via FD-pinned `openat` + `O_NOFOLLOW` in Rust) so the owning user's
    ///   GUI (`⌘L`) and CLI (`rfor logs` / `rfor clear-logs`) can inspect startup failures and
    ///   clear logs even when the tunnel is disconnected.
    /// - Falls back to `/Library/Logs/rfor/rfor-ne.log` (`0700`/`0600` root) when no validated
    ///   user home directory is present.
    /// Untrusted `log_path` keys in `providerConfiguration` are never consulted.
    private static func privateLogPath(conf: [String: Any]?) -> String {
        if let rawUserDir = conf?["geo_user_dir"] as? String,
           let username = validatedUsernameFromUserDir(rawUserDir) {
            return "/Users/\(username)/Library/Logs/rfor/rfor-ne.log"
        }
        return "/Library/Logs/rfor/rfor-ne.log"
    }

    /// Extract `<user>` from `/Users/<user>/Library/...` only after verifying via `lstat` that
    /// `/Users`, `/Users/<user>`, and `/Users/<user>/Library` are real non-symlink directories
    /// owned by the same non-root UID and not group/world-writable (`0o022 == 0`).
    private static func validatedUsernameFromUserDir(_ raw: String) -> String? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.hasPrefix("/Users/") else { return nil }
        let comps = trimmed.split(separator: "/", omittingEmptySubsequences: true).map(String.init)
        guard comps.count >= 3,
              comps[0] == "Users",
              !comps[1].isEmpty,
              comps[1] != ".",
              comps[1] != "..",
              comps[1] != "Shared",
              comps[1] != "Guest",
              comps[2] == "Library" else {
            return nil
        }
        let user = comps[1]
        var usersSt = stat()
        guard lstat("/Users", &usersSt) == 0,
              (usersSt.st_mode & S_IFMT) == S_IFDIR else {
            return nil
        }
        var homeSt = stat()
        let homePath = "/Users/\(user)"
        guard lstat(homePath, &homeSt) == 0,
              (homeSt.st_mode & S_IFMT) == S_IFDIR,
              homeSt.st_uid != 0,
              (homeSt.st_mode & 0o022) == 0 else {
            return nil
        }
        var libSt = stat()
        let libPath = "/Users/\(user)/Library"
        guard lstat(libPath, &libSt) == 0,
              (libSt.st_mode & S_IFMT) == S_IFDIR,
              libSt.st_uid == homeSt.st_uid,
              (libSt.st_mode & 0o022) == 0 else {
            return nil
        }
        return user
    }

    /// Validate a caller-supplied user Geo override directory before passing it to
    /// the root extension's Geo loader: must be `/Users/<user>/Library/Application Support/rfor/geo`,
    /// contain no symlinks at ANY component from `/Users/<user>` down to `geo`,
    /// share the exact non-root owner UID of `/Users/<user>`, and never be group/world-writable.
    private static func validatedUserGeoDir(_ raw: String) -> String? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.hasPrefix("/Users/") else { return nil }
        let comps = trimmed.split(separator: "/", omittingEmptySubsequences: true).map(String.init)
        guard comps.count == 6,
              comps[0] == "Users",
              !comps[1].isEmpty,
              comps[1] != ".",
              comps[1] != "..",
              comps[1] != "Shared",
              comps[2] == "Library",
              comps[3] == "Application Support",
              comps[4] == "rfor",
              comps[5] == "geo" else {
            return nil
        }

        var expectedUid: uid_t? = nil
        var prefix = "/Users"
        for idx in 1..<comps.count {
            prefix += "/" + comps[idx]
            var st = stat()
            if lstat(prefix, &st) != 0 {
                return nil
            }
            let isDir = (st.st_mode & S_IFMT) == S_IFDIR
            if !isDir || st.st_uid == 0 || (st.st_mode & 0o022) != 0 {
                return nil
            }
            if let uid = expectedUid {
                if st.st_uid != uid {
                    return nil
                }
            } else {
                expectedUid = st.st_uid
            }
        }
        return prefix
    }

    private func refreshGeoSearchDirs() {
        let conf = (protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration
        // Priority order for bare GEOIP/GEOSITE filenames:
        // 1. Validated user-updatable directory (/Users/<user>/Library/Application Support/rfor/geo)
        //    — verified non-symlink, non-group/world-writable, owner-matched, size-capped in Rust.
        // 2. Signed bundled copy inside this system extension's Resources (staged by sysextd).
        var geoDirs: [String] = []
        if let rawUserDir = conf?["geo_user_dir"] as? String,
           let safeUserDir = Self.validatedUserGeoDir(rawUserDir) {
            geoDirs.append(safeUserDir)
        }
        if let extRes = Bundle.main.resourcePath, !extRes.isEmpty {
            geoDirs.append(extRes)
        }
        let joinedDirs = geoDirs.joined(separator: "\n")
        joinedDirs.withCString { ptr in
            rfor_ne_set_geo_dirs(ptr)
        }
    }

    private func buildTunnelNetworkSettings() -> (NETransparentProxyNetworkSettings, Bool, [String]) {
        let settings = NETransparentProxyNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        // Apple rejects NENetworkRule entries whose address is 0.0.0.0 or :: when port is 0.
        // Cover all routable IPv4 (1.0.0.0..255.255.255.255) and Global Unicast IPv6 (2000::/3)
        // using non-wildcard, properly masked CIDR prefixes.
        let allCidrs = [
            "1.0.0.0/8",
            "2.0.0.0/7",
            "4.0.0.0/6",
            "8.0.0.0/5",
            "16.0.0.0/4",
            "32.0.0.0/3",
            "64.0.0.0/2",
            "128.0.0.0/1",
            "2000::/3",
        ]
        let udpEnabled = rfor_ne_udp_enabled()
        var included: [NENetworkRule] = []
        for cidr in allCidrs {
            if let rule = makeNetworkRule(cidr: cidr, proto: .TCP) {
                included.append(rule)
            }
            if udpEnabled, let rule = makeNetworkRule(cidr: cidr, proto: .UDP) {
                included.append(rule)
            }
        }
        settings.includedNetworkRules = included

        var cidrLines: [String] = []
        if let ptr = rfor_ne_excluded_cidrs_alloc() {
            defer { rfor_ne_free_string(ptr) }
            let text = String(cString: ptr)
            cidrLines = text.split(separator: "\n").map(String.init)
        } else {
            os_log("rfor_ne_excluded_cidrs_alloc returned null", log: neLog, type: .error)
        }
        var excluded: [NENetworkRule] = []
        for cidr in cidrLines {
            if cidr.hasPrefix("0.0.0.0/") || cidr.hasPrefix("::/") {
                continue
            }
            if let rule = makeNetworkRule(cidr: cidr, proto: .any) {
                excluded.append(rule)
            }
        }
        if !excluded.isEmpty {
            settings.excludedNetworkRules = excluded
        }
        return (settings, udpEnabled, cidrLines)
    }

    override func startProxy(
        options: [String: Any]? = nil,
        completionHandler: @escaping (Error?) -> Void
    ) {
        let conf = (protocolConfiguration as? NETunnelProviderProtocol)?.providerConfiguration
        let logPath = Self.privateLogPath(conf: conf)

        // Apply any Clear Traffic / Clear Logs actions queued while disconnected BEFORE
        // starting so old entries are wiped while any new startup errors are preserved.
        if (options?["clear_traffic"] as? NSNumber)?.boolValue == true {
            rfor_ne_clear_traffic()
        }
        if (options?["clear_logs"] as? NSNumber)?.boolValue == true {
            logPath.withCString { logPtr in
                rfor_ne_clear_logs_at(logPtr)
            }
        }

        guard let yaml = conf?["config_yaml"] as? String, !yaml.isEmpty else {
            let errMsg = "Missing config_yaml in providerConfiguration"
            logPath.withCString { logPtr in
                errMsg.withCString { msgPtr in
                    rfor_ne_log_error(logPtr, msgPtr)
                }
            }
            let err = NSError(
                domain: "rfor.ne",
                code: 1,
                userInfo: [NSLocalizedDescriptionKey: errMsg]
            )
            os_log("startProxy failed: missing config_yaml", log: neLog, type: .error)
            completionHandler(err)
            return
        }
        refreshGeoSearchDirs()

        var errBuf = [CChar](repeating: 0, count: 1024)
        let rc = yaml.withCString { yamlPtr in
            logPath.withCString { logPtr in
                rfor_ne_start(yamlPtr, logPtr, &errBuf, errBuf.count)
            }
        }
        if rc != 0 {
            let msg = String(cString: errBuf)
            os_log("rfor_ne_start failed: %{public}@", log: neLog, type: .error, msg)
            completionHandler(NSError(domain: "rfor.ne", code: Int(rc), userInfo: [NSLocalizedDescriptionKey: msg]))
            return
        }

        let (settings, udpEnabled, excludedCidrs) = buildTunnelNetworkSettings()
        setTunnelNetworkSettings(settings) { error in
            if let error = error {
                let errMsg = "setTunnelNetworkSettings failed: \(error.localizedDescription)"
                logPath.withCString { logPtr in
                    errMsg.withCString { msgPtr in
                        rfor_ne_log_error(logPtr, msgPtr)
                    }
                }
                os_log("setTunnelNetworkSettings failed: %{public}@", log: neLog, type: .error, error.localizedDescription)
                rfor_ne_stop()
            } else {
                self.settingsLock.lock()
                self.appliedUdpEnabled = udpEnabled
                self.appliedExcludedCidrs = excludedCidrs
                self.settingsLock.unlock()
                os_log("rfor NETransparentProxyProvider started cleanly", log: neLog, type: .info)
            }
            completionHandler(error)
        }
    }

    override func stopProxy(
        with reason: NEProviderStopReason,
        completionHandler: @escaping () -> Void
    ) {
        os_log("stopProxy reason=%d", log: neLog, type: .info, reason.rawValue)
        rfor_ne_stop()
        completionHandler()
    }

    override func handleAppMessage(
        _ messageData: Data,
        completionHandler: ((Data?) -> Void)?
    ) {
        guard let msg = String(data: messageData, encoding: .utf8) else {
            completionHandler?("ERR:invalid utf8".data(using: .utf8))
            return
        }
        if msg == "STATS" {
            if let ptr = rfor_ne_traffic_json() {
                let json = String(cString: ptr)
                rfor_ne_free_string(ptr)
                completionHandler?(json.data(using: .utf8))
            } else {
                completionHandler?("{}".data(using: .utf8))
            }
            return
        }
        if msg == "CLEAR_TRAFFIC" {
            rfor_ne_clear_traffic()
            completionHandler?("OK".data(using: .utf8))
            return
        }
        if msg == "LOGS" {
            if let ptr = rfor_ne_logs_tail() {
                let text = String(cString: ptr)
                rfor_ne_free_string(ptr)
                completionHandler?(text.data(using: .utf8))
            } else {
                completionHandler?("".data(using: .utf8))
            }
            return
        }
        if msg == "CLEAR_LOGS" {
            rfor_ne_clear_logs()
            completionHandler?("OK".data(using: .utf8))
            return
        }
        if msg.hasPrefix("RELOAD\n") {
            refreshGeoSearchDirs()
            let yaml = String(msg.dropFirst("RELOAD\n".count))
            var errBuf = [CChar](repeating: 0, count: 1024)
            let rc = yaml.withCString { ptr in
                rfor_ne_reload_yaml(ptr, &errBuf, errBuf.count)
            }
            if rc != 0 {
                let errStr = String(cString: errBuf)
                os_log("hot-reload failed: %{public}@", log: neLog, type: .error, errStr)
                completionHandler?("ERR:\(errStr)".data(using: .utf8))
                return
            }

            let (newSettings, udpEnabled, excludedCidrs) = buildTunnelNetworkSettings()
            settingsLock.lock()
            let rulesChanged = (udpEnabled != appliedUdpEnabled) || (excludedCidrs != appliedExcludedCidrs)
            settingsLock.unlock()

            if rulesChanged {
                setTunnelNetworkSettings(newSettings) { error in
                    if let error = error {
                        os_log("hot-reload setTunnelNetworkSettings failed: %{public}@", log: neLog, type: .error, error.localizedDescription)
                        completionHandler?("ERR:setTunnelNetworkSettings failed: \(error.localizedDescription)".data(using: .utf8))
                    } else {
                        self.settingsLock.lock()
                        self.appliedUdpEnabled = udpEnabled
                        self.appliedExcludedCidrs = excludedCidrs
                        self.settingsLock.unlock()
                        os_log("rfor NETransparentProxyProvider hot-reloaded with updated network rules", log: neLog, type: .info)
                        completionHandler?("OK".data(using: .utf8))
                    }
                }
            } else {
                os_log("rfor NETransparentProxyProvider hot-reloaded cleanly", log: neLog, type: .info)
                completionHandler?("OK".data(using: .utf8))
            }
            return
        }
        completionHandler?("ERR:unknown command".data(using: .utf8))
    }

    override func handleNewFlow(_ flow: NEAppProxyFlow) -> Bool {
        // Never intercept sockets explicitly bound to a specific network interface
        // (IP_BOUND_IF / NWParameters.requiredInterface). Corporate VPN clients
        // (e.g. AliLang/OpenConnect, WireGuard, Tailscale), office-vs-home probes
        // bound to en0, and system network daemons rely on interface binding;
        // re-dialing unbound breaks those probes and triggers VPN utun flapping.
        if #available(macOS 11.1, *), flow.isBound {
            if let iface = flow.networkInterface {
                let ifName = String(cString: nw_interface_get_name(iface))
                os_log(
                    "Bypassing interface-bound flow on %{public}@ from %{public}@",
                    log: neLog,
                    type: .debug,
                    ifName,
                    flow.metaData.sourceAppSigningIdentifier
                )
            }
            return false
        }
        if let iface = flow.networkInterface,
           nw_interface_get_type(iface) == nw_interface_type_loopback {
            return false
        }

        let sourceApp = resolveSourceApp(flow: flow)

        if let tcpFlow = flow as? NEAppProxyTCPFlow {
            guard let remote = tcpFlow.remoteEndpoint as? NWHostEndpoint,
                  let dstPort = UInt16(remote.port) else {
                return false
            }
            let dstIp = remote.hostname
            let shouldIntercept = dstIp.withCString { ipPtr in
                sourceApp.signingId.withCString { sigPtr in
                    sourceApp.exePath.withCString { exePtr in
                        rfor_ne_should_intercept_tcp(ipPtr, dstPort, sigPtr, exePtr)
                    }
                }
            }
            if !shouldIntercept {
                return false
            }
            let srcIp = dstIp.contains(":") ? "::1" : "127.0.0.1"
            let bridge = TcpFlowBridge(
                flow: tcpFlow,
                srcIp: srcIp,
                srcPort: 0,
                dstIp: dstIp,
                dstPort: dstPort,
                remoteHostname: tcpFlow.remoteHostname,
                signingId: sourceApp.signingId,
                exePath: sourceApp.exePath
            )
            bridge.start()
            return true
        }

        if let udpFlow = flow as? NEAppProxyUDPFlow {
            let shouldIntercept = sourceApp.signingId.withCString { sigPtr in
                sourceApp.exePath.withCString { exePtr in
                    rfor_ne_should_intercept_udp_flow(sigPtr, exePtr)
                }
            }
            if !shouldIntercept {
                return false
            }
            let localHost = udpFlow.localEndpoint as? NWHostEndpoint
            let rawHost = localHost?.hostname ?? ""
            let strippedHost = rawHost.split(separator: "%", maxSplits: 1).first.map(String.init) ?? ""
            var v4 = in_addr()
            var v6 = in6_addr()
            let srcIp: String
            if !strippedHost.isEmpty,
               (inet_pton(AF_INET, strippedHost, &v4) == 1 || inet_pton(AF_INET6, strippedHost, &v6) == 1) {
                srcIp = strippedHost
            } else {
                srcIp = rawHost.contains(":") ? "::" : "0.0.0.0"
            }
            let srcPort = localHost.flatMap { UInt16($0.port) } ?? 0
            let bridge = UdpFlowBridge(
                flow: udpFlow,
                srcIp: srcIp,
                srcPort: srcPort,
                signingId: sourceApp.signingId,
                exePath: sourceApp.exePath
            )
            bridge.start()
            return true
        }

        return false
    }
}

autoreleasepool {
    NEProvider.startSystemExtensionMode()
}
dispatchMain()
