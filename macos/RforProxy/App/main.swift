import Foundation
import NetworkExtension
import SystemExtensions

private let extensionBundleID: String = {
    let appId = Bundle.main.bundleIdentifier ?? "yuguorui.RforApp"
    return "\(appId).RforExtension"
}()
private let managerDescription = "rfor Transparent Proxy"

final class ExtensionDelegate: NSObject, OSSystemExtensionRequestDelegate {
    let semaphore = DispatchSemaphore(value: 0)
    var exitCode: Int32 = 1

    func request(
        _ request: OSSystemExtensionRequest,
        actionForReplacingExtension existing: OSSystemExtensionProperties,
        withExtension ext: OSSystemExtensionProperties
    ) -> OSSystemExtensionRequest.ReplacementAction {
        print("Replacing system extension \(existing.bundleVersion) -> \(ext.bundleVersion)")
        return .replace
    }

    func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {
        print("NEEDS_USER_APPROVAL: approve \(extensionBundleID) in System Settings > General > Login Items & Extensions > Network Extensions")
        exitCode = 2
        semaphore.signal()
    }

    func request(
        _ request: OSSystemExtensionRequest,
        didFinishWithResult result: OSSystemExtensionRequest.Result
    ) {
        print("EXTENSION_OK result=\(result.rawValue)")
        exitCode = 0
        semaphore.signal()
    }

    func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) {
        fputs("EXTENSION_ERROR: \(error)\n", stderr)
        exitCode = 1
        semaphore.signal()
    }
}

private func statusName(_ status: NEVPNStatus) -> String {
    switch status {
    case .invalid: return "invalid"
    case .disconnected: return "disconnected"
    case .connecting: return "connecting"
    case .connected: return "connected"
    case .reasserting: return "reasserting"
    case .disconnecting: return "disconnecting"
    @unknown default: return "unknown(\(status.rawValue))"
    }
}

private func submitExtensionRequest(activate: Bool) -> Never {
    let delegate = ExtensionDelegate()
    let req = activate
        ? OSSystemExtensionRequest.activationRequest(
            forExtensionWithIdentifier: extensionBundleID,
            queue: .main
        )
        : OSSystemExtensionRequest.deactivationRequest(
            forExtensionWithIdentifier: extensionBundleID,
            queue: .main
        )
    req.delegate = delegate
    OSSystemExtensionManager.shared.submitRequest(req)
    DispatchQueue.global().async {
        _ = delegate.semaphore.wait(timeout: .now() + 30)
        exit(delegate.exitCode)
    }
    RunLoop.main.run()
    exit(1)
}

private func loadOrCreateManager(completion: @escaping (NETransparentProxyManager?, Error?) -> Void) {
    NETransparentProxyManager.loadAllFromPreferences { managers, error in
        if let error = error {
            completion(nil, error)
            return
        }
        if let existing = managers?.first(where: {
            ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == extensionBundleID
        }) {
            completion(existing, nil)
            return
        }
        let manager = NETransparentProxyManager()
        manager.localizedDescription = managerDescription
        let proto = NETunnelProviderProtocol()
        proto.providerBundleIdentifier = extensionBundleID
        proto.serverAddress = "rfor"
        manager.protocolConfiguration = proto
        completion(manager, nil)
    }
}

/// Validate at the `rfor.app` entry point that the YAML configuration is structurally valid
/// for `NETransparentProxyProvider` (`traffic-intercept.mode`, `ports`, `bypass-cidrs`,
/// `app-filter-mode`, `outbounds` URLs, and numeric UDP settings). Returns `nil` when valid,
/// or a human-readable error message when invalid.
func validateRforAppNeModeConfig(_ yaml: String) -> String? {
    func stripComment(_ raw: String) -> String {
        var inSingle = false
        var inDouble = false
        var prevBackslash = false
        var out = ""
        for ch in raw {
            if ch == "'" && !inDouble {
                inSingle.toggle()
                out.append(ch)
                prevBackslash = false
                continue
            }
            if ch == "\"" && !inSingle && !prevBackslash {
                inDouble.toggle()
                out.append(ch)
                prevBackslash = false
                continue
            }
            if ch == "#" && !inSingle && !inDouble {
                break
            }
            prevBackslash = (ch == "\\" && inDouble && !prevBackslash)
            out.append(ch)
        }
        return out.trimmingCharacters(in: .whitespaces)
    }

    func unquote(_ s: String) -> String {
        let t = s.trimmingCharacters(in: .whitespaces)
        if t.count >= 2 && ((t.hasPrefix("\"") && t.hasSuffix("\"")) || (t.hasPrefix("'") && t.hasSuffix("'"))) {
            return String(t.dropFirst().dropLast()).trimmingCharacters(in: .whitespaces)
        }
        return t
    }

    func validatePortToken(_ raw: String) -> String? {
        let tok = unquote(raw)
        if tok.isEmpty {
            return "Invalid empty port entry in traffic-intercept.ports."
        }
        let hasDash = tok.contains("-")
        let hasColon = tok.contains(":")
        if hasDash && hasColon {
            return "Invalid port range '\(tok)' in traffic-intercept.ports."
        }
        if hasDash || hasColon {
            let sep: Character = hasDash ? "-" : ":"
            let parts = tok.split(separator: sep, omittingEmptySubsequences: false)
            guard parts.count == 2,
                  let start = Int(parts[0].trimmingCharacters(in: .whitespaces)),
                  let end = Int(parts[1].trimmingCharacters(in: .whitespaces)) else {
                return "Invalid port range '\(tok)': expected start-end."
            }
            guard start >= 1 && start <= 65535 && end >= 1 && end <= 65535 else {
                return "Port range '\(tok)' must use ports between 1 and 65535."
            }
            guard start <= end else {
                return "Port range '\(tok)' start (\(start)) exceeds end (\(end))."
            }
            return nil
        }
        guard let port = Int(tok) else {
            return "Invalid port '\(tok)': expected a number or start-end range."
        }
        guard port >= 1 && port <= 65535 else {
            return "Port '\(tok)' must be between 1 and 65535."
        }
        return nil
    }

    func validateBypassCidr(_ raw: String) -> String? {
        let trimmed = unquote(raw)
        if trimmed.isEmpty {
            return "traffic-intercept.bypass-cidrs item must not be empty."
        }
        let parts = trimmed.split(separator: "/", omittingEmptySubsequences: false)
        if parts.count > 2 {
            return "Invalid bypass-cidrs entry '\(trimmed)'."
        }
        let host = String(parts[0])
        var v4 = in_addr()
        var v6 = in6_addr()
        let isV4 = inet_pton(AF_INET, host, &v4) == 1
        let isV6 = !isV4 && inet_pton(AF_INET6, host, &v6) == 1
        guard isV4 || isV6 else {
            return "Invalid bypass-cidrs IP/CIDR '\(trimmed)'."
        }
        if parts.count == 2 {
            guard let prefix = Int(parts[1]) else {
                return "Invalid bypass-cidrs prefix in '\(trimmed)'."
            }
            let maxPrefix = isV4 ? 32 : 128
            guard prefix >= 1 && prefix <= maxPrefix else {
                return prefix == 0
                    ? "bypass-cidrs cannot contain default route '\(trimmed)'."
                    : "Invalid bypass-cidrs prefix /\(prefix) in '\(trimmed)'."
            }
        }
        return nil
    }

    func validateOutboundUrl(_ rawValue: String, outboundName: String) -> String? {
        let trimmedRaw = rawValue.trimmingCharacters(in: .whitespaces)
        if trimmedRaw.isEmpty || trimmedRaw.lowercased() == "null" || trimmedRaw == "~" {
            // Unquoted empty/null YAML scalar maps to Direct
            return nil
        }
        let isQuoted = (trimmedRaw.hasPrefix("\"") && trimmedRaw.hasSuffix("\""))
            || (trimmedRaw.hasPrefix("'") && trimmedRaw.hasSuffix("'"))
        let unquoted = unquote(trimmedRaw)
        if unquoted.isEmpty {
            // Explicit empty string `url: ""` is rejected by Rust config parser
            return isQuoted
                ? "Outbound '\(outboundName)' has an empty url; remove url: for direct egress."
                : nil
        }
        guard let comps = URLComponents(string: unquoted),
              let scheme = comps.scheme?.lowercased() else {
            return "Outbound '\(outboundName)' has invalid url '\(unquoted)'."
        }
        switch scheme {
        case "drop":
            return nil
        case "socks", "socks5":
            guard let host = comps.host, !host.isEmpty else {
                return "Outbound '\(outboundName)' SOCKS5 url '\(unquoted)' is missing host."
            }
            guard let port = comps.port, port >= 1 && port <= 65535 else {
                return "Outbound '\(outboundName)' SOCKS5 url '\(unquoted)' must include a port (1-65535)."
            }
            return nil
        default:
            return "Outbound '\(outboundName)' has unsupported url scheme '\(scheme)' (expected socks5:// or drop://)."
        }
    }

    let lines = yaml.components(separatedBy: .newlines)
    var currentSection = ""
    var currentListKey: String? = nil
    var currentListIndent = 0
    var foundInterceptSection = false
    var modeValue: String? = nil
    var currentOutboundName = "unknown"

    let positiveTimeoutKeys = Set(["udp-timeout", "udp-fullcone-socket-timeout"])
    let nonNegativeLimitKeys = Set(["udp-max-sessions", "udp-fullcone-max-sockets", "udp-fullcone-rate-limit"])

    for line in lines {
        let stripped = stripComment(line)
        if stripped.isEmpty { continue }
        let indent = line.prefix { $0 == " " || $0 == "\t" }.count

        if indent == 0 && !stripped.hasPrefix("- ") {
            currentListKey = nil
            if stripped.hasPrefix("traffic-intercept:") {
                foundInterceptSection = true
                let rest = String(stripped.dropFirst("traffic-intercept:".count)).trimmingCharacters(in: .whitespaces)
                if rest.hasPrefix("{") && rest.hasSuffix("}") {
                    currentSection = ""
                    let inner = rest.dropFirst().dropLast()
                    for part in inner.split(separator: ",") {
                        let kv = part.split(separator: ":", maxSplits: 1)
                        if kv.count == 2 && unquote(String(kv[0])) == "mode" {
                            modeValue = unquote(String(kv[1])).lowercased()
                        }
                    }
                } else if rest.isEmpty {
                    currentSection = "traffic-intercept"
                } else {
                    return "Invalid 'traffic-intercept' section in config; expected a mapping with 'mode: auto' (or 'ne')."
                }
            } else if stripped.hasSuffix(":") {
                currentSection = String(stripped.dropLast()).trimmingCharacters(in: .whitespaces)
            } else {
                currentSection = ""
                if let colonIdx = stripped.firstIndex(of: ":") {
                    let key = String(stripped[..<colonIdx]).trimmingCharacters(in: .whitespaces)
                    let valStr = unquote(String(stripped[stripped.index(after: colonIdx)...]))
                    if positiveTimeoutKeys.contains(key) {
                        guard let n = Int64(valStr), n > 0 else {
                            return "'\(key)' must be a positive integer (> 0), got '\(valStr)'."
                        }
                    } else if nonNegativeLimitKeys.contains(key) {
                        guard let n = Int64(valStr), n >= 0 else {
                            return "'\(key)' must be an integer >= 0, got '\(valStr)'."
                        }
                    }
                }
            }
            continue
        }

        if currentSection == "traffic-intercept" {
            if let listKey = currentListKey {
                if indent >= currentListIndent && stripped.hasPrefix("- ") {
                    let item = String(stripped.dropFirst(2))
                    if listKey == "ports", let err = validatePortToken(item) {
                        return err
                    }
                    if listKey == "bypass-cidrs", let err = validateBypassCidr(item) {
                        return err
                    }
                    continue
                } else {
                    currentListKey = nil
                }
            }
            if stripped.hasPrefix("mode:") {
                modeValue = unquote(String(stripped.dropFirst("mode:".count))).lowercased()
            } else if stripped.hasPrefix("app-filter-mode:") {
                let v = unquote(String(stripped.dropFirst("app-filter-mode:".count))).lowercased()
                if !v.isEmpty && !["allowlist", "allowlist-only", "blocklist", "blocklist-only", "all"].contains(v) {
                    return "Invalid traffic-intercept.app-filter-mode '\(v)': expected 'allowlist' or 'blocklist'."
                }
            } else if stripped.hasPrefix("ports:") {
                let rest = String(stripped.dropFirst("ports:".count)).trimmingCharacters(in: .whitespaces)
                if rest.hasPrefix("[") && rest.hasSuffix("]") {
                    let inner = String(rest.dropFirst().dropLast()).trimmingCharacters(in: .whitespaces)
                    if !inner.isEmpty {
                        for tok in inner.split(separator: ",", omittingEmptySubsequences: false) {
                            if let err = validatePortToken(String(tok)) {
                                return err
                            }
                        }
                    }
                } else if rest.isEmpty {
                    currentListKey = "ports"
                    currentListIndent = indent
                } else if rest.lowercased() != "null" && rest != "~" {
                    return "traffic-intercept.ports must be a YAML list (e.g. [80, 443, \"8000-8080\"])."
                }
            } else if stripped.hasPrefix("bypass-cidrs:") {
                let rest = String(stripped.dropFirst("bypass-cidrs:".count)).trimmingCharacters(in: .whitespaces)
                if rest.hasPrefix("[") && rest.hasSuffix("]") {
                    let inner = String(rest.dropFirst().dropLast()).trimmingCharacters(in: .whitespaces)
                    if !inner.isEmpty {
                        for tok in inner.split(separator: ",", omittingEmptySubsequences: false) {
                            if let err = validateBypassCidr(String(tok)) {
                                return err
                            }
                        }
                    }
                } else if rest.isEmpty {
                    currentListKey = "bypass-cidrs"
                    currentListIndent = indent
                } else if rest.lowercased() != "null" && rest != "~" {
                    return "traffic-intercept.bypass-cidrs must be a YAML list."
                }
            }
        } else if currentSection == "outbounds" {
            var rest = stripped
            if rest.hasPrefix("- ") {
                currentOutboundName = "unknown"
                rest = String(rest.dropFirst(2)).trimmingCharacters(in: .whitespaces)
            }
            if rest.hasPrefix("name:") {
                let name = unquote(String(rest.dropFirst("name:".count)))
                if name.isEmpty {
                    return "Outbound name must not be empty."
                }
                currentOutboundName = name
            } else if rest.hasPrefix("url:") {
                let rawVal = String(rest.dropFirst("url:".count))
                if let err = validateOutboundUrl(rawVal, outboundName: currentOutboundName) {
                    return err
                }
            }
        }
    }

    guard foundInterceptSection else {
        return "rfor.app requires 'traffic-intercept.mode: auto' (or 'ne'/'tproxy'); missing 'traffic-intercept' defaults to 'manual', which is only supported by the standalone rfor CLI."
    }
    guard let mode = modeValue, !mode.isEmpty else {
        return "rfor.app requires 'traffic-intercept.mode: auto' (or 'ne'/'tproxy'); 'traffic-intercept.mode' is missing."
    }
    switch mode {
    case "auto", "ne", "tproxy":
        return nil
    case "manual":
        return "rfor.app does not support 'traffic-intercept.mode: manual' (use 'mode: auto' or 'ne' in rfor.app, or run the standalone rfor CLI for manual SOCKS5 mode)."
    default:
        return "rfor.app does not support 'traffic-intercept.mode: \(mode)'; expected 'auto' (or 'ne'/'tproxy')."
    }
}

private func startProxy(configPath: String) -> Never {
    let yaml: String
    do {
        yaml = try String(contentsOfFile: configPath, encoding: .utf8)
    } catch {
        fputs("Failed to read config \(configPath): \(error)\n", stderr)
        exit(1)
    }
    if let modeErr = validateRforAppNeModeConfig(yaml) {
        fputs("\(modeErr)\n", stderr)
        exit(1)
    }

    loadOrCreateManager { manager, error in
        if let error = error {
            fputs("loadAllFromPreferences failed: \(error)\n", stderr)
            exit(1)
        }
        guard let manager = manager else {
            fputs("No NETransparentProxyManager returned\n", stderr)
            exit(1)
        }

        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
        let geoUserDir = appSupport?.appendingPathComponent("rfor/geo").path ?? ""
        let proto = (manager.protocolConfiguration as? NETunnelProviderProtocol) ?? NETunnelProviderProtocol()
        proto.providerBundleIdentifier = extensionBundleID
        proto.serverAddress = "rfor"
        proto.providerConfiguration = [
            "config_yaml": yaml,
            "geo_user_dir": geoUserDir,
        ]
        manager.protocolConfiguration = proto
        manager.localizedDescription = managerDescription
        manager.isEnabled = true

        manager.saveToPreferences { saveError in
            if let saveError = saveError {
                fputs("saveToPreferences failed: \(saveError)\n", stderr)
                exit(1)
            }
            manager.loadFromPreferences { reloadError in
                if let reloadError = reloadError {
                    fputs("loadFromPreferences failed: \(reloadError)\n", stderr)
                    exit(1)
                }
                DispatchQueue.main.async {
                    let beginStart: () -> Void = {
                        do {
                            try manager.connection.startVPNTunnel()
                        } catch {
                            fputs("startVPNTunnel failed: \(error)\n", stderr)
                            exit(1)
                        }
                        let deadline = Date().addingTimeInterval(20)
                        Timer.scheduledTimer(withTimeInterval: 0.25, repeats: true) { timer in
                            let st = manager.connection.status
                            if st == .connected {
                                timer.invalidate()
                                print("PROXY_CONNECTED status=\(statusName(st))")
                                exit(0)
                            }
                            if Date() >= deadline {
                                timer.invalidate()
                                fputs("PROXY_START_TIMEOUT status=\(statusName(st))\n", stderr)
                                exit(1)
                            }
                        }
                    }

                    // If already connected/connecting, stop first and wait for .disconnected
                    // so the new config is guaranteed to be loaded instead of a no-op start.
                    let cur = manager.connection.status
                    if cur == .connected || cur == .connecting || cur == .reasserting {
                        manager.connection.stopVPNTunnel()
                        let stopDeadline = Date().addingTimeInterval(10)
                        Timer.scheduledTimer(withTimeInterval: 0.15, repeats: true) { stopTimer in
                            let st = manager.connection.status
                            if st == .disconnected || st == .invalid {
                                stopTimer.invalidate()
                                beginStart()
                            } else if Date() >= stopDeadline {
                                stopTimer.invalidate()
                                fputs("PROXY_RESTART_STOP_TIMEOUT status=\(statusName(st))\n", stderr)
                                exit(1)
                            }
                        }
                    } else {
                        beginStart()
                    }
                }
            }
        }
    }
    RunLoop.main.run()
    exit(1)
}

private func stopProxy() -> Never {
    NETransparentProxyManager.loadAllFromPreferences { managers, error in
        if let error = error {
            fputs("loadAllFromPreferences failed: \(error)\n", stderr)
            exit(1)
        }
        guard let manager = managers?.first(where: {
            ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == extensionBundleID
        }) else {
            print("PROXY_STOPPED (no manager configured)")
            exit(0)
        }
        manager.connection.stopVPNTunnel()
        DispatchQueue.main.async {
            let deadline = Date().addingTimeInterval(10)
            Timer.scheduledTimer(withTimeInterval: 0.2, repeats: true) { timer in
                let st = manager.connection.status
                if st == .disconnected || st == .invalid {
                    timer.invalidate()
                    print("PROXY_STOPPED status=\(statusName(st))")
                    exit(0)
                }
                if Date() >= deadline {
                    timer.invalidate()
                    fputs("PROXY_STOP_TIMEOUT status=\(statusName(st))\n", stderr)
                    exit(1)
                }
            }
        }
    }
    RunLoop.main.run()
    exit(1)
}

private func reloadProxy(configPath: String) -> Never {
    let yaml: String
    do {
        yaml = try String(contentsOfFile: configPath, encoding: .utf8)
    } catch {
        fputs("Failed to read config \(configPath): \(error)\n", stderr)
        exit(1)
    }
    if let modeErr = validateRforAppNeModeConfig(yaml) {
        fputs("\(modeErr)\n", stderr)
        exit(1)
    }

    NETransparentProxyManager.loadAllFromPreferences { managers, error in
        if let error = error {
            fputs("loadAllFromPreferences failed: \(error)\n", stderr)
            exit(1)
        }
        guard let manager = managers?.first(where: {
            ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == extensionBundleID
        }), let session = manager.connection as? NETunnelProviderSession else {
            fputs("No active NETransparentProxyManager session\n", stderr)
            exit(1)
        }
        guard manager.connection.status == .connected else {
            fputs("Proxy is not connected (status=\(statusName(manager.connection.status)))\n", stderr)
            exit(1)
        }
        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
        let geoUserDir = appSupport?.appendingPathComponent("rfor/geo").path ?? ""
        let proto = (manager.protocolConfiguration as? NETunnelProviderProtocol) ?? NETunnelProviderProtocol()
        proto.providerBundleIdentifier = extensionBundleID
        proto.serverAddress = "rfor"
        proto.providerConfiguration = [
            "config_yaml": yaml,
            "geo_user_dir": geoUserDir,
        ]
        manager.protocolConfiguration = proto

        guard let payload = "RELOAD\n\(yaml)".data(using: .utf8) else {
            exit(1)
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 15) {
            fputs("PROXY_HOT_RELOAD_TIMEOUT\n", stderr)
            exit(1)
        }
        do {
            try session.sendProviderMessage(payload) { resp in
                let text = resp.flatMap { String(data: $0, encoding: .utf8) } ?? ""
                if text == "OK" {
                    manager.saveToPreferences { saveError in
                        if let saveError = saveError {
                            fputs("PROXY_HOT_RELOAD_PERSIST_FAILED: \(saveError)\n", stderr)
                            exit(1)
                        }
                        print("PROXY_HOT_RELOADED")
                        exit(0)
                    }
                } else {
                    fputs("PROXY_HOT_RELOAD_FAILED: \(text)\n", stderr)
                    exit(1)
                }
            }
        } catch {
            fputs("sendProviderMessage failed: \(error)\n", stderr)
            exit(1)
        }
    }
    RunLoop.main.run()
    exit(1)
}

func userPrivateLogFilePath() -> String {
    FileManager.default.homeDirectoryForCurrentUser
        .appendingPathComponent("Library/Logs/rfor/rfor-ne.log")
        .path
}

/// Safely read the tail of `~/Library/Logs/rfor/rfor-ne.log` using `O_NOFOLLOW` and `fstat`
/// ownership/regular-file checks so GUI (`⌘L`) and CLI (`rfor logs`) can view startup failures
/// and recent logs even when the tunnel is disconnected.
func readUserPrivateLogTailLines(maxLines: Int = 300) -> [String] {
    let path = userPrivateLogFilePath()
    let fd = Darwin.open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
    guard fd >= 0 else { return [] }
    defer { Darwin.close(fd) }

    var st = stat()
    guard fstat(fd, &st) == 0,
          (st.st_mode & S_IFMT) == S_IFREG,
          st.st_uid == geteuid(),
          st.st_size > 0 else {
        return []
    }

    let maxTailBytes: off_t = 262_144
    let startOffset: off_t = st.st_size > maxTailBytes ? (st.st_size - maxTailBytes) : 0
    guard lseek(fd, startOffset, SEEK_SET) >= 0 else { return [] }

    let toRead = Int(st.st_size - startOffset)
    var buf = [UInt8](repeating: 0, count: toRead)
    var total = 0
    while total < toRead {
        let n = buf.withUnsafeMutableBytes { rawBuf -> Int in
            guard let base = rawBuf.baseAddress else { return -1 }
            return Darwin.read(fd, base.advanced(by: total), toRead - total)
        }
        if n <= 0 { break }
        total += n
    }
    guard total > 0 else { return [] }

    var slice = buf[0..<total]
    if startOffset > 0, let nlIdx = slice.firstIndex(of: 0x0A) {
        slice = slice[(nlIdx + 1)..<total]
    }
    let text = String(decoding: slice, as: UTF8.self)
    let lines = text.components(separatedBy: .newlines).filter { !$0.isEmpty }
    return lines.count > maxLines ? Array(lines.suffix(maxLines)) : lines
}

/// Safely truncate `~/Library/Logs/rfor/rfor-ne.log` (and unlink `.1` backup) with `O_NOFOLLOW`
/// so `clearLogs()` and `rfor clear-logs` take effect immediately even while disconnected.
func clearUserPrivateLogFiles() {
    let path = userPrivateLogFilePath()
    let fd = Darwin.open(path, O_WRONLY | O_NOFOLLOW | O_CLOEXEC)
    if fd >= 0 {
        var st = stat()
        if fstat(fd, &st) == 0,
           (st.st_mode & S_IFMT) == S_IFREG,
           st.st_uid == geteuid() {
            _ = ftruncate(fd, 0)
        }
        Darwin.close(fd)
    }
    let backup = path + ".1"
    var bst = stat()
    if lstat(backup, &bst) == 0,
       (bst.st_mode & S_IFMT) == S_IFREG,
       bst.st_uid == geteuid() {
        _ = Darwin.unlink(backup)
    }
}

private func runLogsCliCommand(clear: Bool) -> Never {
    if clear {
        clearUserPrivateLogFiles()
    }
    NETransparentProxyManager.loadAllFromPreferences { managers, error in
        if error != nil {
            if clear {
                print("OK")
            } else {
                let tail = readUserPrivateLogTailLines(maxLines: 300)
                if !tail.isEmpty { print(tail.joined(separator: "\n")) }
            }
            exit(0)
        }
        if let manager = managers?.first(where: {
            ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == extensionBundleID
        }),
           manager.connection.status == .connected,
           let session = manager.connection as? NETunnelProviderSession,
           let payload = (clear ? "CLEAR_LOGS" : "LOGS").data(using: .utf8) {
            DispatchQueue.main.asyncAfter(deadline: .now() + 10) {
                fputs("PROVIDER_COMMAND_TIMEOUT (\(clear ? "CLEAR_LOGS" : "LOGS"))\n", stderr)
                exit(1)
            }
            if (try? session.sendProviderMessage(payload) { resp in
                if let resp = resp, let text = String(data: resp, encoding: .utf8), !text.isEmpty {
                    print(text)
                } else if clear {
                    print("OK")
                }
                exit(0)
            }) != nil {
                return
            }
        }
        // Disconnected fallback: read or clear the user-owned `0600` log file directly.
        if clear {
            print("OK")
        } else {
            let tail = readUserPrivateLogTailLines(maxLines: 300)
            if !tail.isEmpty {
                print(tail.joined(separator: "\n"))
            }
        }
        exit(0)
    }
    RunLoop.main.run()
    exit(1)
}

private func sendProviderTextCommand(_ command: String) -> Never {
    NETransparentProxyManager.loadAllFromPreferences { managers, error in
        if let error = error {
            fputs("loadAllFromPreferences failed: \(error)\n", stderr)
            exit(1)
        }
        guard let manager = managers?.first(where: {
            ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == extensionBundleID
        }), let session = manager.connection as? NETunnelProviderSession else {
            fputs("No active NETransparentProxyManager session\n", stderr)
            exit(1)
        }
        guard manager.connection.status == .connected else {
            fputs("Proxy is not connected (status=\(statusName(manager.connection.status)))\n", stderr)
            exit(1)
        }
        guard let payload = command.data(using: .utf8) else {
            exit(1)
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 10) {
            fputs("PROVIDER_COMMAND_TIMEOUT (\(command))\n", stderr)
            exit(1)
        }
        do {
            try session.sendProviderMessage(payload) { resp in
                if let resp = resp, let text = String(data: resp, encoding: .utf8), !text.isEmpty {
                    print(text)
                }
                exit(0)
            }
        } catch {
            fputs("sendProviderMessage failed: \(error)\n", stderr)
            exit(1)
        }
    }
    RunLoop.main.run()
    exit(1)
}

private func printStatus() -> Never {
    NETransparentProxyManager.loadAllFromPreferences { managers, error in
        if let error = error {
            fputs("loadAllFromPreferences failed: \(error)\n", stderr)
            exit(1)
        }
        guard let manager = managers?.first(where: {
            ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == extensionBundleID
        }) else {
            print("PROXY_STATUS configured=false status=none")
            exit(0)
        }
        print("PROXY_STATUS configured=true enabled=\(manager.isEnabled) status=\(statusName(manager.connection.status))")
        exit(0)
    }
    RunLoop.main.run()
    exit(1)
}

let args = Array(CommandLine.arguments.dropFirst()).filter { !$0.hasPrefix("-psn_") }
guard let cmd = args.first else {
    runGuiApp()
}

switch cmd {
case "gui":
    runGuiApp()
case "activate":
    submitExtensionRequest(activate: true)
case "deactivate":
    submitExtensionRequest(activate: false)
case "start":
    guard args.count == 2 else {
        fputs("Usage: rfor start <config.yaml>\n", stderr)
        exit(2)
    }
    startProxy(configPath: args[1])
case "stop":
    stopProxy()
case "reload":
    guard args.count >= 2 else {
        fputs("Usage: rfor reload <config.yaml>\n", stderr)
        exit(2)
    }
    reloadProxy(configPath: args[1])
case "logs":
    runLogsCliCommand(clear: false)
case "clear-logs":
    runLogsCliCommand(clear: true)
case "stats":
    sendProviderTextCommand("STATS")
case "status":
    printStatus()
case "snapshot":
    let outDir = args.count >= 2 ? args[1] : "/tmp/rfor-snapshots"
    let trafficJson = args.count >= 3 ? args[2] : nil
    runGuiSnapshot(outDir: outDir, trafficJsonPath: trafficJson)
default:
    fputs("Usage: rfor [gui|activate|deactivate|start <config.yaml>|reload <config.yaml>|logs|clear-logs|stats|stop|status]\n", stderr)
    exit(2)
}
