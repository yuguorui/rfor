import AppKit
import CryptoKit
import Darwin
import Foundation
import NetworkExtension
import SwiftUI
import SystemExtensions
import UniformTypeIdentifiers

private let guiAppBundleID: String = Bundle.main.bundleIdentifier ?? "yuguorui.RforApp"
private let guiExtensionBundleID: String = "\(guiAppBundleID).RforExtension"
private let guiManagerDescription = "rfor Transparent Proxy"

// MARK: - Models & DTOs

enum AppFilterMode: String, CaseIterable, Identifiable {
    case blocklistOnly = "All Apps (Blocklist)"
    case allowlistMode = "Allowlist Only"

    var id: String { rawValue }
}

enum TrafficFilterScope: String, CaseIterable, Identifiable {
    case all = "All"
    case managed = "Managed"
    case bypassed = "Bypassed"

    var id: String { rawValue }
}

enum RoutingRuleMatchType: String, CaseIterable, Identifiable {
    case domainSuffix = "DOMAIN-SUFFIX"
    case domain = "DOMAIN"
    case domainKeyword = "DOMAIN-KEYWORD"
    case ipCidr = "IP-CIDR"
    case geosite = "GEOSITE"
    case geoip = "GEOIP"

    var id: String { rawValue }

    var shortLabel: String {
        switch self {
        case .domainSuffix: return "SUFFIX"
        case .domain: return "DOMAIN"
        case .domainKeyword: return "KEYWORD"
        case .ipCidr: return "CIDR"
        case .geosite: return "GEOSITE"
        case .geoip: return "GEOIP"
        }
    }

    var placeholder: String {
        switch self {
        case .domainSuffix: return "example.com"
        case .domain: return "api.example.com"
        case .domainKeyword: return "google"
        case .ipCidr: return "93.184.216.34/32"
        case .geosite: return "cn (or geosite.dat:google)"
        case .geoip: return "cn (or geoip.dat:us)"
        }
    }
}

struct RoutingRuleEntry: Identifiable, Equatable {
    let id: UUID
    var type: String
    var pattern: String
    var target: String

    init(id: UUID = UUID(), type: String, pattern: String, target: String) {
        self.id = id
        self.type = type
        self.pattern = pattern
        self.target = target
    }

    var shortTypeBadge: String {
        switch type.uppercased() {
        case "DOMAIN-SUFFIX": return "SUFFIX"
        case "DOMAIN": return "DOMAIN"
        case "DOMAIN-KEYWORD": return "KEYWORD"
        case "IP-CIDR": return "CIDR"
        default: return type.uppercased()
        }
    }

    var yamlLine: String {
        if type.uppercased() == "DEFAULT" {
            return "DEFAULT,,\(target)"
        }
        return "\(type),\(pattern),\(target)"
    }
}

enum LogFilterPreset: String, CaseIterable, Identifiable {
    case all = "All"
    case proxy = "PROXY"
    case appBypass = "Bypass"
    case drop = "DROP"
    case error = "Error"

    var id: String { rawValue }
}

struct InstalledAppInfo: Identifiable, Hashable {
    let id: String
    let name: String
    let bundleId: String
    let path: String
    let isSystemApp: Bool
}

struct AppTrafficEntryDTO: Codable, Identifiable, Equatable {
    let app_key: String
    let display_name: String
    let signing_id: String
    let exe_path: String
    let app_bundle_path: String
    let proxied_flows: UInt64
    let direct_flows: UInt64
    let bypassed_flows: UInt64
    let dropped_flows: UInt64
    let tx_bytes: UInt64
    let rx_bytes: UInt64
    let last_target: String
    let last_action: String
    let last_outbound: String
    let last_seen: UInt64

    var id: String { app_key }
}

struct RecentFlowEntryDTO: Codable, Identifiable, Equatable {
    let id: UInt64
    let timestamp: UInt64
    let app_key: String
    let display_name: String
    let signing_id: String
    let exe_path: String
    let protocolName: String
    let target: String
    let action: String
    let outbound: String
    let bytes: UInt64
    let count: UInt64

    enum CodingKeys: String, CodingKey {
        case id, timestamp, app_key, display_name, signing_id, exe_path
        case protocolName = "protocol"
        case target, action, outbound, bytes, count
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        id = try c.decode(UInt64.self, forKey: .id)
        timestamp = try c.decode(UInt64.self, forKey: .timestamp)
        app_key = try c.decode(String.self, forKey: .app_key)
        display_name = try c.decode(String.self, forKey: .display_name)
        signing_id = try c.decode(String.self, forKey: .signing_id)
        exe_path = try c.decode(String.self, forKey: .exe_path)
        protocolName = try c.decode(String.self, forKey: .protocolName)
        target = try c.decode(String.self, forKey: .target)
        action = try c.decode(String.self, forKey: .action)
        outbound = try c.decode(String.self, forKey: .outbound)
        bytes = try c.decode(UInt64.self, forKey: .bytes)
        count = try c.decodeIfPresent(UInt64.self, forKey: .count) ?? 1
    }
}

struct AppTrafficSnapshotDTO: Codable, Equatable {
    let updated_at: UInt64
    let apps: [AppTrafficEntryDTO]
    let recent_flows: [RecentFlowEntryDTO]
}

/// Unified row item combining live-observed Apps and explicitly configured idle rules.
struct UnifiedAppRowItem: Identifiable, Equatable {
    let id: String
    let displayName: String
    let identifier: String
    let exePath: String
    let bundlePath: String
    let live: AppTrafficEntryDTO?
    let configuredOnly: Bool
}

// MARK: - macOS Design Tokens, Vibrancy & Icon Components

struct RforPalette {
    let isDark: Bool

    // Dedicated Light & Dark levels (never naive inversion)
    var canvas: Color { isDark ? Color(red: 0.110, green: 0.110, blue: 0.118) : Color.white }
    var chrome: Color { isDark ? Color(red: 0.145, green: 0.145, blue: 0.157) : Color(red: 0.965, green: 0.965, blue: 0.973) }
    var card: Color { isDark ? Color(red: 0.180, green: 0.180, blue: 0.196) : Color.white }
    var inputBg: Color { isDark ? Color.white.opacity(0.07) : Color.black.opacity(0.045) }
    var hairline: Color { isDark ? Color.white.opacity(0.09) : Color.black.opacity(0.08) }
    var strongHairline: Color { isDark ? Color.white.opacity(0.15) : Color.black.opacity(0.13) }
    var rowHover: Color { isDark ? Color.white.opacity(0.05) : Color.black.opacity(0.032) }
    var rowSelected: Color { isDark ? Color(red: 0.039, green: 0.518, blue: 1.0).opacity(0.20) : Color(red: 0.0, green: 0.478, blue: 1.0).opacity(0.095) }

    var textPrimary: Color { isDark ? Color(red: 0.961, green: 0.961, blue: 0.969) : Color(red: 0.114, green: 0.114, blue: 0.122) }
    var textSecondary: Color { isDark ? Color(red: 0.596, green: 0.596, blue: 0.616) : Color(red: 0.431, green: 0.431, blue: 0.451) }
    var textTertiary: Color { isDark ? Color(red: 0.420, green: 0.420, blue: 0.440) : Color(red: 0.620, green: 0.620, blue: 0.645) }

    // Apple System Accessible Semantic Accents
    var blue: Color { isDark ? Color(red: 0.039, green: 0.518, blue: 1.0) : Color(red: 0.0, green: 0.478, blue: 1.0) }
    var green: Color { isDark ? Color(red: 0.188, green: 0.820, blue: 0.345) : Color(red: 0.141, green: 0.541, blue: 0.239) }
    var greenDot: Color { isDark ? Color(red: 0.188, green: 0.820, blue: 0.345) : Color(red: 0.204, green: 0.780, blue: 0.349) }
    var orange: Color { isDark ? Color(red: 1.0, green: 0.624, blue: 0.039) : Color(red: 0.788, green: 0.416, blue: 0.0) }
    var orangeDot: Color { isDark ? Color(red: 1.0, green: 0.624, blue: 0.039) : Color(red: 1.0, green: 0.584, blue: 0.0) }
    var pink: Color { isDark ? Color(red: 1.0, green: 0.216, blue: 0.373) : Color(red: 0.843, green: 0.0, blue: 0.251) }
    var redSwitch: Color { isDark ? Color(red: 0.945, green: 0.310, blue: 0.286) : Color(red: 0.898, green: 0.267, blue: 0.251) }
}

enum RforMascotLoader {
    static let image: NSImage? = {
        if let url = Bundle.main.url(forResource: "AppIcon", withExtension: "icns"),
           let img = NSImage(contentsOf: url) {
            return img
        }
        if let url = Bundle.main.resourceURL?.appendingPathComponent("AppIcon.icns"),
           let img = NSImage(contentsOf: url) {
            return img
        }
        let devPaths = [
            "macos/RforProxy/Resources/AppIcon.png",
            "target/macos-ne/rfor.app/Contents/Resources/AppIcon.icns",
            "target/macos-ne/RforApp.app/Contents/Resources/AppIcon.icns"
        ]
        for p in devPaths {
            if let img = NSImage(contentsOfFile: p) {
                return img
            }
        }
        return nil
    }()
}

struct AppMascotView: View {
    let size: CGFloat
    var body: some View {
        if let img = RforMascotLoader.image {
            Image(nsImage: img)
                .resizable()
                .interpolation(.high)
                .aspectRatio(contentMode: .fit)
                .frame(width: size, height: size)
                .shadow(color: .black.opacity(0.12), radius: size > 40 ? 6 : 1.5, y: size > 40 ? 3 : 1)
        } else {
            ZStack {
                RoundedRectangle(cornerRadius: size * 0.24, style: .continuous)
                    .fill(LinearGradient(
                        colors: [Color(red: 0.96, green: 0.45, blue: 0.20), Color(red: 0.80, green: 0.25, blue: 0.14)],
                        startPoint: .topLeading,
                        endPoint: .bottomTrailing
                    ))
                Image(systemName: "shield.lefthalf.filled")
                    .font(.system(size: size * 0.5, weight: .semibold))
                    .foregroundColor(.white)
            }
            .frame(width: size, height: size)
        }
    }
}

/// Renders genuine macOS .app bundle icons when present, and crisp macOS squircle
/// symbol badges for CLI binaries, XPC services, and system daemons (never blank squares).
struct AppIconBadge: View {
    let item: UnifiedAppRowItem
    let bundleIcon: NSImage?
    let size: CGFloat

    private var glyphSpec: (symbol: String, top: Color, bottom: Color) {
        let lowerName = item.displayName.lowercased()
        let lowerId = item.identifier.lowercased()
        let lowerExe = item.exePath.lowercased()

        if lowerName.contains("safari") || lowerId.contains("safari") {
            return ("safari.fill", Color(red: 0.18, green: 0.62, blue: 1.0), Color(red: 0.05, green: 0.40, blue: 0.92))
        }
        if lowerName.contains("weather") || lowerId.contains("weather") {
            return ("cloud.sun.fill", Color(red: 0.24, green: 0.66, blue: 0.98), Color(red: 0.12, green: 0.46, blue: 0.86))
        }
        if lowerName.contains("rfor") || lowerExe.contains("rfor") {
            return ("point.3.connected.trianglepath.dotted", Color(red: 0.96, green: 0.47, blue: 0.22), Color(red: 0.82, green: 0.28, blue: 0.16))
        }
        if lowerName == "curl" || lowerName == "dig" || lowerName == "ssh" || lowerName == "git"
            || lowerName.hasPrefix("python") || lowerName.hasPrefix("node") || lowerExe.hasPrefix("/usr/bin/") || lowerExe.hasPrefix("/opt/") {
            return ("terminal.fill", Color(red: 0.28, green: 0.30, blue: 0.36), Color(red: 0.16, green: 0.17, blue: 0.21))
        }
        if lowerId.hasPrefix("com.apple.") || lowerName.hasSuffix("d") || lowerExe.contains("/libexec/") || lowerExe.contains(".framework/") {
            return ("gearshape.2.fill", Color(red: 0.52, green: 0.55, blue: 0.61), Color(red: 0.36, green: 0.39, blue: 0.45))
        }
        return ("app.fill", Color(red: 0.36, green: 0.50, blue: 0.96), Color(red: 0.22, green: 0.34, blue: 0.82))
    }

    var body: some View {
        if let nsImg = bundleIcon {
            Image(nsImage: nsImg)
                .resizable()
                .interpolation(.high)
                .aspectRatio(contentMode: .fit)
                .frame(width: size, height: size)
        } else {
            let spec = glyphSpec
            let radius = size * 0.24
            ZStack {
                RoundedRectangle(cornerRadius: radius, style: .continuous)
                    .fill(LinearGradient(
                        colors: [spec.top, spec.bottom],
                        startPoint: .top,
                        endPoint: .bottom
                    ))
                RoundedRectangle(cornerRadius: radius, style: .continuous)
                    .strokeBorder(Color.white.opacity(0.22), lineWidth: 0.5)
                Image(systemName: spec.symbol)
                    .font(.system(size: size * 0.48, weight: .semibold))
                    .foregroundColor(.white)
                    .shadow(color: .black.opacity(0.18), radius: 1, y: 0.5)
            }
            .frame(width: size, height: size)
            .shadow(color: .black.opacity(0.10), radius: 1.5, y: 0.8)
        }
    }
}

func formattedAppTitle(for item: UnifiedAppRowItem) -> String {
    let raw = item.displayName
    if raw.hasPrefix("com.apple.") {
        let trimmed = String(raw.dropFirst("com.apple.".count))
        let parts = trimmed.split(separator: ".").map(String.init)
        if parts.count >= 2 {
            return parts.joined(separator: " ")
        }
        return trimmed
    }
    return raw
}

func appKindTag(for item: UnifiedAppRowItem) -> String? {
    if !item.bundlePath.isEmpty && item.bundlePath.hasSuffix(".app") {
        return nil
    }
    let exe = item.exePath.lowercased()
    if exe.contains(".xpc/") || exe.contains("xpcservices") || item.displayName.hasPrefix("com.apple.") {
        return "System"
    }
    if exe.contains("/libexec/") || exe.contains(".framework/") || item.displayName.hasSuffix("d") {
        return "Daemon"
    }
    if exe.hasPrefix("/usr/bin/") || exe.hasPrefix("/opt/") || exe.hasSuffix(".bin") || item.displayName == "curl" || item.displayName == "dig" {
        return "CLI"
    }
    return nil
}

struct VisualEffectBackground: NSViewRepresentable {
    let material: NSVisualEffectView.Material
    let blendingMode: NSVisualEffectView.BlendingMode

    func makeNSView(context: Context) -> NSVisualEffectView {
        let view = NSVisualEffectView()
        view.material = material
        view.blendingMode = blendingMode
        view.state = .followsWindowActiveState
        return view
    }

    func updateNSView(_ nsView: NSVisualEffectView, context: Context) {
        nsView.material = material
        nsView.blendingMode = blendingMode
    }
}

struct KbdHint: View {
    let text: String
    @Environment(\.colorScheme) private var colorScheme
    var body: some View {
        let p = RforPalette(isDark: colorScheme == .dark)
        Text(text)
            .font(.system(size: 10, weight: .medium, design: .rounded))
            .foregroundColor(p.textTertiary)
            .padding(.horizontal, 4.5)
            .padding(.vertical, 1.5)
            .background(
                RoundedRectangle(cornerRadius: 4, style: .continuous)
                    .fill(p.isDark ? Color.white.opacity(0.07) : Color.black.opacity(0.05))
            )
            .overlay(
                RoundedRectangle(cornerRadius: 4, style: .continuous)
                    .stroke(p.hairline, lineWidth: 0.5)
            )
    }
}

struct ToolbarIconButton: View {
    let symbol: String
    let help: String
    var active: Bool = false
    let action: () -> Void
    @State private var isHovered = false
    @Environment(\.colorScheme) private var colorScheme

    var body: some View {
        let p = RforPalette(isDark: colorScheme == .dark)
        Button(action: action) {
            Image(systemName: symbol)
                .font(.system(size: 12, weight: .medium))
                .foregroundColor(active ? p.blue : (isHovered ? p.textPrimary : p.textSecondary))
                .frame(width: 26, height: 26)
                .background(
                    RoundedRectangle(cornerRadius: 6, style: .continuous)
                        .fill(active ? p.blue.opacity(p.isDark ? 0.18 : 0.11) : (isHovered ? p.rowHover : Color.clear))
                )
                .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .onHover { isHovered = $0 }
        .help(help)
    }
}

struct RowActionButton: View {
    let title: String
    let prominent: Bool
    let help: String
    let action: () -> Void
    @State private var isHovered = false
    @Environment(\.colorScheme) private var colorScheme

    var body: some View {
        let p = RforPalette(isDark: colorScheme == .dark)
        Button(action: action) {
            Text(title)
                .font(.system(size: 11, weight: prominent ? .semibold : .medium))
                .foregroundColor(prominent ? Color.white : (isHovered ? p.textPrimary : p.textSecondary))
                .frame(width: 54, height: 22)
                .background(
                    RoundedRectangle(cornerRadius: 5.5, style: .continuous)
                        .fill(
                            prominent
                                ? (isHovered ? p.blue.opacity(0.88) : p.blue)
                                : (isHovered ? p.rowHover : (p.isDark ? Color.white.opacity(0.04) : Color.black.opacity(0.025)))
                        )
                )
                .overlay(
                    RoundedRectangle(cornerRadius: 5.5, style: .continuous)
                        .stroke(prominent ? Color.white.opacity(0.18) : p.strongHairline, lineWidth: 0.5)
                )
                .shadow(color: prominent ? p.blue.opacity(p.isDark ? 0.28 : 0.18) : .clear, radius: 1.5, y: 0.8)
                .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .onHover { isHovered = $0 }
        .help(help)
    }
}

// MARK: - System Extension Delegate

final class GuiExtDelegate: NSObject, OSSystemExtensionRequestDelegate {
    let onUpdate: (String, Bool?) -> Void
    init(onUpdate: @escaping (String, Bool?) -> Void) {
        self.onUpdate = onUpdate
    }
    func request(
        _ request: OSSystemExtensionRequest,
        actionForReplacingExtension existing: OSSystemExtensionProperties,
        withExtension ext: OSSystemExtensionProperties
    ) -> OSSystemExtensionRequest.ReplacementAction {
        onUpdate("Updating system extension \(existing.bundleVersion) → \(ext.bundleVersion)…", nil)
        return .replace
    }
    func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {
        onUpdate("Allow RforExtension in System Settings › Login Items & Extensions › Network Extensions", false)
    }
    func request(
        _ request: OSSystemExtensionRequest,
        didFinishWithResult result: OSSystemExtensionRequest.Result
    ) {
        onUpdate("System extension activated", true)
    }
    func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) {
        onUpdate("Activation failed: \(error.localizedDescription)", false)
    }
}

// MARK: - View Model

final class RforGuiModel: ObservableObject {
    @Published var isConnected: Bool = false
    @Published var isTransitioning: Bool = false
    @Published var extensionEnabled: Bool = true
    @Published var configPath: String
    @Published var yamlText: String = ""
    @Published var appliedYamlSnapshot: String = ""

    // App policy
    @Published var appMode: AppFilterMode = .blocklistOnly
    @Published var allowlist: [String] = []
    @Published var blocklist: [String] = []
    @Published var installedApps: [InstalledAppInfo] = []

    // Live per-App telemetry
    @Published var trafficApps: [AppTrafficEntryDTO] = []
    @Published var recentFlows: [RecentFlowEntryDTO] = []
    @Published var scope: TrafficFilterScope = .all
    @Published var searchQuery: String = ""
    @Published var selectedAppId: String? = nil

    // Stable display order (append-only row IDs so apps never jump while clicking)
    private var stableRowOrder: [String] = []

    // Progressive-disclosure sheets & floating toast
    @Published var showAddAppSheet: Bool = false
    @Published var showRulesSheet: Bool = false
    @Published var showSettingsSheet: Bool = false
    @Published var showLogsSheet: Bool = false
    @Published var toastText: String? = nil
    @Published var toastIsError: Bool = false

    // Routing rules & available outbounds (synced with YAML `outbounds:` and `rules:`)
    @Published var routingRules: [RoutingRuleEntry] = []
    @Published var defaultRouteTarget: String = "PROXY"
    @Published var outboundNames: [String] = ["PROXY", "DIRECT", "DROP"]
    @Published var isUpdatingGeo: Bool = false
    @Published var geoStatusText: String = "Built-in"

    // Structured settings (inside ⌘, Settings sheet)
    @Published var upstreamProxyUrl: String = "socks5://127.0.0.1:1080"
    @Published var interceptPorts: String = "80, 443"
    @Published var udpEnabled: Bool = true
    @Published var dnsDropNxdomain: Bool = true
    @Published var bypassCidrs: [String] = []
    @Published var newBypassCidr: String = ""

    // Live logs (inside ⌘L Logs sheet)
    @Published var logLines: [String] = []
    @Published var logFilter: LogFilterPreset = .all
    @Published var logSearch: String = ""

    @Published var needsApplicationsInstall: Bool = false
    private let isSnapshotPreview: Bool
    private var extDelegate: GuiExtDelegate?
    private var pollTimer: Timer?
    private var vpnStatusObserver: NSObjectProtocol?
    private var iconCache: [String: NSImage] = [:]
    private static let pendingClearTrafficDefaultsKey = "rfor.pendingClearTrafficOnStart"
    private static let pendingClearLogsDefaultsKey = "rfor.pendingClearLogsOnStart"

    private var cachedManager: NETransparentProxyManager?
    private var isRefreshingStatus: Bool = false
    private var reloadRevision: UInt64 = 0
    private var pendingStartYaml: String? = nil
    private var lastDisconnectFailureLogs: [String] = []
    private var consecutiveTrafficIpcFailures: Int = 0
    private var pendingClearTrafficOnStart: Bool = false {
        didSet {
            if !isSnapshotPreview {
                UserDefaults.standard.set(pendingClearTrafficOnStart, forKey: Self.pendingClearTrafficDefaultsKey)
            }
        }
    }
    private var pendingClearLogsOnStart: Bool = false {
        didSet {
            if !isSnapshotPreview {
                UserDefaults.standard.set(pendingClearLogsOnStart, forKey: Self.pendingClearLogsDefaultsKey)
            }
        }
    }
    var onStatusChange: ((Bool) -> Void)?

    var hasPendingSettingsChanges: Bool {
        !appliedYamlSnapshot.isEmpty && yamlText != appliedYamlSnapshot
    }

    init(isSnapshotPreview: Bool = false) {
        self.isSnapshotPreview = isSnapshotPreview
        self.needsApplicationsInstall = !isSnapshotPreview && !Bundle.main.bundlePath.hasPrefix("/Applications/")
        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
            .appendingPathComponent("rfor", isDirectory: true)
        try? FileManager.default.createDirectory(
            at: appSupport,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        let defaultConf = appSupport.appendingPathComponent("config.yaml").path
        self.configPath = defaultConf

        if let existing = try? String(contentsOfFile: defaultConf, encoding: .utf8), !existing.isEmpty {
            self.yamlText = existing
        } else {
            self.yamlText = Self.defaultYamlTemplate
        }
        self.appliedYamlSnapshot = self.yamlText

        parseFieldsFromYaml()
        refreshGeoStatus()
        if !isSnapshotPreview {
            self.pendingClearTrafficOnStart = UserDefaults.standard.bool(forKey: Self.pendingClearTrafficDefaultsKey)
            self.pendingClearLogsOnStart = UserDefaults.standard.bool(forKey: Self.pendingClearLogsDefaultsKey)
            scanInstalledApps()
            refreshExtensionState()
            syncFromActiveManagerIfNeeded()
            refreshStatus()
            refreshTraffic()
            refreshLogs()
            vpnStatusObserver = NotificationCenter.default.addObserver(
                forName: .NEVPNStatusDidChange,
                object: nil,
                queue: .main
            ) { [weak self] note in
                guard let self = self,
                      let conn = note.object as? NEVPNConnection else { return }
                if let cached = self.cachedManager, cached.connection === conn {
                    self.applyConnectionStatus(conn.status)
                }
            }
            setWindowVisible(true)
        }
    }

    deinit {
        pollTimer?.invalidate()
        if let obs = vpnStatusObserver {
            NotificationCenter.default.removeObserver(obs)
        }
    }

    func setWindowVisible(_ visible: Bool) {
        guard !isSnapshotPreview else { return }
        if visible {
            refreshStatus()
            refreshTraffic()
            if showLogsSheet {
                refreshLogs()
            }
            if pollTimer == nil {
                pollTimer = Timer.scheduledTimer(withTimeInterval: 2.0, repeats: true) { [weak self] _ in
                    guard let self = self else { return }
                    // Avoid burning CPU when the window is completely occluded behind other apps.
                    let hasVisibleWindow = NSApp.windows.contains { win in
                        win.isVisible && win.occlusionState.contains(.visible)
                    }
                    guard hasVisibleWindow else { return }
                    if self.cachedManager == nil {
                        self.refreshStatus()
                    }
                    self.refreshTraffic()
                    if self.showLogsSheet {
                        self.refreshLogs()
                    }
                }
            }
        } else {
            pollTimer?.invalidate()
            pollTimer = nil
        }
    }

    static let defaultYamlTemplate = """
debug: false
udp-enabled: false
drop-reply:
  dns: nxdomain
traffic-intercept:
  mode: auto
  local-traffic: true
  ports: [80, 443]
  bypass-cidrs: []
  app-allowlist: []
  app-blocklist: []
outbounds:
  - name: DROP
    url: drop://0.0.0.0
  - name: PROXY
    url: socks5://127.0.0.1:1080
  - name: DIRECT
rules:
  - DEFAULT,,PROXY
  - GEOSITE,geosite.dat:cn,DIRECT
  - GEOIP,geoip.dat:cn,DIRECT
  - GEOSITE,geosite.dat:google,PROXY
  - GEOSITE,geosite.dat:speedtest,DIRECT
  - GEOSITE,geosite.dat:category-ads,DROP
"""

    // MARK: - Icons & Installed Apps

    func icon(forPath path: String) -> NSImage {
        if let cached = iconCache[path] {
            return cached
        }
        let img = NSWorkspace.shared.icon(forFile: path)
        img.size = NSSize(width: 32, height: 32)
        iconCache[path] = img
        return img
    }

    /// Returns a real macOS .app bundle icon if readable and non-generic; otherwise nil
    /// so AppIconBadge renders a bespoke squircle symbol badge instead of a blank icon.
    func realBundleIcon(for item: UnifiedAppRowItem) -> NSImage? {
        let candidatePath: String?
        if !item.bundlePath.isEmpty,
           item.bundlePath.hasSuffix(".app"),
           FileManager.default.isReadableFile(atPath: item.bundlePath) {
            candidatePath = item.bundlePath
        } else if let installed = installedApps.first(where: { $0.bundleId.caseInsensitiveCompare(item.identifier) == .orderedSame }),
                  FileManager.default.isReadableFile(atPath: installed.path) {
            candidatePath = installed.path
        } else {
            candidatePath = nil
        }

        guard let path = candidatePath else { return nil }
        let img = icon(forPath: path)
        if Self.isGenericPlaceholderIcon(img) {
            return nil
        }
        return img
    }

    private static let genericIconSignatures: Set<Data> = {
        var sigs = Set<Data>()
        let types: [UTType] = [.applicationBundle, .data, .unixExecutable, .folder]
        for t in types {
            let img = NSWorkspace.shared.icon(for: t)
            img.size = NSSize(width: 32, height: 32)
            if let data = thumbnailSignature(img) {
                sigs.insert(data)
            }
        }
        return sigs
    }()

    private static func thumbnailSignature(_ img: NSImage) -> Data? {
        let size = NSSize(width: 16, height: 16)
        let rep = NSBitmapImageRep(
            bitmapDataPlanes: nil,
            pixelsWide: 16,
            pixelsHigh: 16,
            bitsPerSample: 8,
            samplesPerPixel: 4,
            hasAlpha: true,
            isPlanar: false,
            colorSpaceName: .deviceRGB,
            bytesPerRow: 0,
            bitsPerPixel: 0
        )
        guard let rep = rep else { return nil }
        NSGraphicsContext.saveGraphicsState()
        NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep)
        img.draw(in: NSRect(origin: .zero, size: size))
        NSGraphicsContext.restoreGraphicsState()
        return rep.representation(using: .png, properties: [:])
    }

    private static func isGenericPlaceholderIcon(_ img: NSImage) -> Bool {
        guard let sig = thumbnailSignature(img) else { return true }
        return genericIconSignatures.contains(sig)
    }

    func scanInstalledApps() {
        let sources: [(String, Bool)] = [
            ("/Applications", false),
            (NSHomeDirectory() + "/Applications", false),
            ("/System/Applications", true),
            ("/System/Applications/Utilities", true),
        ]
        var found: [InstalledAppInfo] = []
        var seen = Set<String>()
        let fm = FileManager.default

        for (dir, isSys) in sources {
            guard let items = try? fm.contentsOfDirectory(atPath: dir) else { continue }
            for item in items where item.hasSuffix(".app") {
                let fullPath = (dir as NSString).appendingPathComponent(item)
                guard let bundle = Bundle(path: fullPath),
                      let bid = bundle.bundleIdentifier, !bid.isEmpty,
                      bid != guiAppBundleID else {
                    continue
                }
                if seen.insert(bid).inserted {
                    let displayName = (bundle.object(forInfoDictionaryKey: "CFBundleDisplayName") as? String)
                        ?? (bundle.object(forInfoDictionaryKey: "CFBundleName") as? String)
                        ?? (item as NSString).deletingPathExtension
                    found.append(InstalledAppInfo(
                        id: bid,
                        name: displayName,
                        bundleId: bid,
                        path: fullPath,
                        isSystemApp: isSys
                    ))
                }
            }
        }
        found.sort { lhs, rhs in
            if lhs.isSystemApp != rhs.isSystemApp { return !lhs.isSystemApp }
            return lhs.name.localizedCaseInsensitiveCompare(rhs.name) == .orderedAscending
        }
        installedApps = found
    }

    // MARK: - Unified Live + Configured App List

    private func recordStableOrder(liveApps: [AppTrafficEntryDTO]) {
        for entry in liveApps {
            if stableRowOrder.contains(entry.app_key) {
                continue
            }
            // If this app was previously displayed as a configured-only row (`cfg:<rule>`),
            // take over its exact slot in place so the row doesn't jump when traffic arrives.
            if let cfgIdx = stableRowOrder.firstIndex(where: { id in
                guard id.hasPrefix("cfg:") else { return false }
                let rule = String(id.dropFirst(4))
                return matchesPattern(rule, identifier: entry.signing_id, appKey: entry.app_key, exePath: entry.exe_path)
            }) {
                stableRowOrder[cfgIdx] = entry.app_key
            } else {
                stableRowOrder.append(entry.app_key)
            }
        }
        let configured = Array(Set(allowlist + blocklist)).sorted()
        for rule in configured {
            let alreadyLive = liveApps.contains { entry in
                matchesPattern(rule, identifier: entry.signing_id, appKey: entry.app_key, exePath: entry.exe_path)
            }
            let cfgId = "cfg:\(rule)"
            if !alreadyLive && !stableRowOrder.contains(cfgId) {
                stableRowOrder.append(cfgId)
            }
        }
    }

    func allUnifiedApps() -> [UnifiedAppRowItem] {
        var rows: [UnifiedAppRowItem] = trafficApps.map { entry in
            UnifiedAppRowItem(
                id: entry.app_key,
                displayName: entry.display_name,
                identifier: entry.signing_id.isEmpty ? entry.app_key : entry.signing_id,
                exePath: entry.exe_path,
                bundlePath: entry.app_bundle_path,
                live: entry,
                configuredOnly: false
            )
        }

        // Also surface explicitly configured rules that have not yet generated traffic.
        let configured = Array(Set(allowlist + blocklist)).sorted()
        for rule in configured {
            let alreadySeen = trafficApps.contains { entry in
                matchesPattern(rule, identifier: entry.signing_id, appKey: entry.app_key, exePath: entry.exe_path)
            }
            if !alreadySeen {
                let matchedApp = installedApps.first {
                    $0.bundleId.caseInsensitiveCompare(rule) == .orderedSame
                        || ($0.path as NSString).lastPathComponent.caseInsensitiveCompare(rule) == .orderedSame
                        || $0.path.caseInsensitiveCompare(rule) == .orderedSame
                }
                rows.append(UnifiedAppRowItem(
                    id: "cfg:\(rule)",
                    displayName: matchedApp?.name ?? rule,
                    identifier: rule,
                    exePath: matchedApp?.path ?? "",
                    bundlePath: matchedApp?.path ?? "",
                    live: nil,
                    configuredOnly: true
                ))
            }
        }

        var rankById: [String: Int] = [:]
        for (idx, id) in stableRowOrder.enumerated() {
            rankById[id] = idx
        }
        return rows.enumerated().sorted { lhs, rhs in
            let lRank = rankById[lhs.element.id] ?? (stableRowOrder.count + lhs.offset)
            let rRank = rankById[rhs.element.id] ?? (stableRowOrder.count + rhs.offset)
            return lRank < rRank
        }.map(\.element)
    }

    func filteredUnifiedApps() -> [UnifiedAppRowItem] {
        let q = searchQuery.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return allUnifiedApps().filter { item in
            switch scope {
            case .all:
                break
            case .managed:
                if !isItemManaged(item) { return false }
            case .bypassed:
                if isItemManaged(item) { return false }
            }
            if q.isEmpty { return true }
            return item.displayName.lowercased().contains(q)
                || item.identifier.lowercased().contains(q)
                || (item.live?.last_target.lowercased().contains(q) ?? false)
        }
    }

    private func matchesPattern(_ rawPat: String, identifier: String, appKey: String, exePath: String) -> Bool {
        let pat = rawPat.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !pat.isEmpty else { return false }
        var candidates: [String] = []
        if !identifier.isEmpty { candidates.append(identifier.lowercased()) }
        if !appKey.isEmpty { candidates.append(appKey.lowercased()) }
        if !exePath.isEmpty {
            let lower = exePath.lowercased()
            candidates.append(lower)
            candidates.append((lower as NSString).lastPathComponent)
            var prefix = ""
            for comp in lower.split(separator: "/") {
                prefix += "/" + comp
                if comp.hasSuffix(".app") {
                    candidates.append(prefix)
                    candidates.append(String(comp))
                    candidates.append(String(comp.dropLast(4)))
                }
            }
        }
        return candidates.contains { cand in
            if pat.hasSuffix("*") {
                return cand.hasPrefix(String(pat.dropLast()))
            }
            return cand == pat
        }
    }

    func isItemAllowedByPolicy(_ item: UnifiedAppRowItem) -> Bool {
        let key = item.live?.app_key ?? item.identifier
        let blocked = blocklist.contains {
            matchesPattern($0, identifier: item.identifier, appKey: key, exePath: item.exePath)
        }
        if blocked { return false }
        if appMode == .allowlistMode {
            return allowlist.contains {
                matchesPattern($0, identifier: item.identifier, appKey: key, exePath: item.exePath)
            }
        }
        return true
    }

    /// True if the App is managed by rfor (traffic enters rfor routing rules instead of bypassing).
    func isItemManaged(_ item: UnifiedAppRowItem) -> Bool {
        isItemAllowedByPolicy(item)
    }

    func selectedAppItem() -> UnifiedAppRowItem? {
        guard let id = selectedAppId else { return nil }
        return allUnifiedApps().first { $0.id == id }
    }

    func flowsForSelectedApp() -> [RecentFlowEntryDTO] {
        guard let item = selectedAppItem(), let live = item.live else { return [] }
        return Array(recentFlows.filter { $0.app_key == live.app_key }.prefix(200))
    }

    // MARK: - Optimistic One-Click Proxy Actions (Zero-Downtime Hot Reload)

    /// Choose the canonical rule token when toggling an app.
    /// For user-facing macOS `.app` bundles (outside `/System/Library/`), use the
    /// outermost `.app` bundle name (e.g. `AliLang.app`, `Brave Browser.app`) so a
    /// single toggle cleanly covers the main app AND all nested helpers/daemons/VPN
    /// sub-bundles inside it. For CLI binaries and system daemons, keep the exact
    /// signing identifier / path.
    private func preferredRuleIdentifier(identifier: String, exePath: String, bundlePath: String) -> String {
        let candidatePath = !bundlePath.isEmpty ? bundlePath : exePath
        if !candidatePath.isEmpty {
            var prefix = ""
            for comp in candidatePath.split(separator: "/") {
                prefix += "/" + comp
                if comp.hasSuffix(".app") {
                    if !prefix.hasPrefix("/System/Library/") {
                        return String(comp)
                    }
                    break
                }
            }
        }
        return identifier
    }

    func setAppProxied(
        identifier: String,
        displayName: String,
        exePath: String = "",
        bundlePath: String = "",
        proxied: Bool,
        applyNow: Bool = true
    ) {
        let effectivePath = !exePath.isEmpty ? exePath : bundlePath
        let ruleToken = preferredRuleIdentifier(identifier: identifier, exePath: exePath, bundlePath: bundlePath)
        let matchesTarget: (String) -> Bool = { raw in
            let p = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if p == identifier.lowercased() || p == ruleToken.lowercased() {
                return true
            }
            return self.matchesPattern(raw, identifier: identifier, appKey: identifier, exePath: effectivePath)
        }

        var label = proxied ? "Now managing \(displayName)" : "Bypassed \(displayName)"
        if proxied {
            let removedWildcards = blocklist.filter { $0.contains("*") && matchesTarget($0) }
            blocklist.removeAll(where: matchesTarget)
            if appMode == .allowlistMode && !allowlist.contains(where: matchesTarget) {
                allowlist.append(ruleToken)
                allowlist.sort()
            }
            if !removedWildcards.isEmpty {
                label = "Now managing \(displayName) (removed wildcard \(removedWildcards.joined(separator: ", ")))"
            }
        } else {
            if appMode == .allowlistMode {
                if identifier.contains("*") {
                    // Toggling OFF a wildcard row directly removes that exact wildcard rule.
                    allowlist.removeAll { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == identifier.lowercased() }
                    blocklist.removeAll { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == identifier.lowercased() }
                } else {
                    // Remove exact matching allowlist entries, but preserve wildcards (e.g. `com.google.*`)
                    // by overriding this specific app in `blocklist` (which takes precedence over `allowlist`).
                    allowlist.removeAll { !$0.contains("*") && matchesTarget($0) }
                    if allowlist.contains(where: matchesTarget) {
                        blocklist.removeAll { !$0.contains("*") && matchesTarget($0) }
                        if !blocklist.contains(where: matchesTarget) {
                            blocklist.append(ruleToken)
                            blocklist.sort()
                        }
                        label = "Bypassed \(displayName) (overrides wildcard allowlist)"
                    }
                }
            } else {
                // Upgrade any narrower non-wildcard identifier (e.g. `com.alibaba.alilang3.osx`)
                // to the canonical bundle token (e.g. `AliLang.app`) without dropping wildcards.
                blocklist.removeAll { !$0.contains("*") && matchesTarget($0) }
                if !blocklist.contains(where: matchesTarget) {
                    blocklist.append(ruleToken)
                    blocklist.sort()
                }
            }
        }

        if applyNow {
            syncAppListsIntoYaml()
            let saved = saveConfigToDisk()
            if saved {
                showToast(label, isError: false)
            }
            hotReloadRunningExtension(fallbackOnError: true, savedDiskOverride: saved)
        }
    }

    func switchAppMode(_ newMode: AppFilterMode) {
        guard appMode != newMode else { return }
        appMode = newMode
        syncAppListsIntoYaml()
        let saved = saveConfigToDisk()
        if saved {
            showToast("Switched to \(newMode.rawValue)", isError: false)
        }
        hotReloadRunningExtension(fallbackOnError: true, savedDiskOverride: saved)
    }

    func handleDroppedFileURLs(_ urls: [URL]) -> Bool {
        var addedNames: [String] = []
        for url in urls {
            let identifier: String
            let displayName: String
            if url.pathExtension == "app",
               let bundle = Bundle(url: url),
               let bid = bundle.bundleIdentifier, !bid.isEmpty {
                identifier = bid
                displayName = (bundle.object(forInfoDictionaryKey: "CFBundleDisplayName") as? String)
                    ?? (bundle.object(forInfoDictionaryKey: "CFBundleName") as? String)
                    ?? url.deletingPathExtension().lastPathComponent
            } else {
                identifier = url.path
                displayName = url.lastPathComponent
            }
            let targetProxied = (appMode == .allowlistMode)
            setAppProxied(
                identifier: identifier,
                displayName: displayName,
                exePath: url.path,
                bundlePath: url.pathExtension == "app" ? url.path : "",
                proxied: targetProxied,
                applyNow: false
            )
            addedNames.append(displayName)
        }
        guard !addedNames.isEmpty else { return false }
        syncAppListsIntoYaml()
        let saved = saveConfigToDisk()
        if saved {
            let summary = addedNames.count == 1 ? addedNames[0] : "\(addedNames.count) apps"
            let label = (appMode == .allowlistMode) ? "Now managing \(summary)" : "Bypassed \(summary)"
            showToast(label, isError: false)
        }
        hotReloadRunningExtension(fallbackOnError: true, savedDiskOverride: saved)
        return true
    }

    func showToast(_ text: String, isError: Bool) {
        withAnimation(.easeOut(duration: 0.2)) {
            toastText = text
            toastIsError = isError
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 2.4) { [weak self] in
            if self?.toastText == text {
                withAnimation(.easeOut(duration: 0.25)) {
                    self?.toastText = nil
                }
            }
        }
    }

    // MARK: - Telemetry & Preferences Sync

    func syncFromActiveManagerIfNeeded() {
        NETransparentProxyManager.loadAllFromPreferences { [weak self] managers, _ in
            guard let self = self else { return }
            guard let mgr = managers?.first(where: {
                ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == guiExtensionBundleID
            }),
                  let proto = mgr.protocolConfiguration as? NETunnelProviderProtocol,
                  let conf = proto.providerConfiguration else {
                return
            }
            DispatchQueue.main.async {
                self.cachedManager = mgr
                self.applyConnectionStatus(mgr.connection.status)
                // Only adopt providerConfiguration YAML when no local config file exists yet;
                // otherwise the local config file is the source of truth (including live hot-reloads).
                if !FileManager.default.fileExists(atPath: self.configPath),
                   let activeYaml = conf["config_yaml"] as? String, !activeYaml.isEmpty,
                   !self.hasPendingSettingsChanges {
                    self.yamlText = activeYaml
                    self.appliedYamlSnapshot = activeYaml
                    self.parseFieldsFromYaml()
                }
                self.refreshTraffic()
                self.refreshLogs()
            }
        }
    }

    private func applyTrafficSnapshot(_ snap: AppTrafficSnapshotDTO) {
        recordStableOrder(liveApps: snap.apps)
        if snap.apps != trafficApps {
            trafficApps = snap.apps
        }
        if snap.recent_flows != recentFlows {
            recentFlows = snap.recent_flows
        }
    }

    func refreshTraffic() {
        guard let session = cachedManager?.connection as? NETunnelProviderSession,
              cachedManager?.connection.status == .connected else {
            return
        }
        // Flush any disconnected-state Clear Traffic before reading STATS so stale
        // extension-side entries can never reappear upon reconnecting.
        if pendingClearTrafficOnStart {
            if let clearPayload = "CLEAR_TRAFFIC".data(using: .utf8) {
                do {
                    try session.sendProviderMessage(clearPayload) { [weak self] resp in
                        guard let self = self else { return }
                        let ack = resp.flatMap { String(data: $0, encoding: .utf8) } ?? ""
                        if ack == "OK" {
                            DispatchQueue.main.async {
                                self.pendingClearTrafficOnStart = false
                                self.refreshTraffic()
                            }
                        }
                    }
                } catch {
                    NSLog("rfor GUI: CLEAR_TRAFFIC IPC failed: %@", error.localizedDescription)
                }
            }
            return
        }
        guard let payload = "STATS".data(using: .utf8) else { return }
        do {
            try session.sendProviderMessage(payload) { [weak self] resp in
                guard let self = self else { return }
                guard let data = resp else {
                    DispatchQueue.main.async { self.recordTrafficIpcFailure("Empty STATS response from extension") }
                    return
                }
                do {
                    let snap = try JSONDecoder().decode(AppTrafficSnapshotDTO.self, from: data)
                    DispatchQueue.main.async {
                        self.consecutiveTrafficIpcFailures = 0
                        guard !self.pendingClearTrafficOnStart else { return }
                        self.applyTrafficSnapshot(snap)
                    }
                } catch {
                    DispatchQueue.main.async {
                        self.recordTrafficIpcFailure("Failed to decode traffic stats: \(error.localizedDescription)")
                    }
                }
            }
        } catch {
            recordTrafficIpcFailure("Traffic IPC failed: \(error.localizedDescription)")
        }
    }

    private func recordTrafficIpcFailure(_ message: String) {
        NSLog("rfor GUI: %@", message)
        consecutiveTrafficIpcFailures += 1
        if consecutiveTrafficIpcFailures == 3 {
            showToast(message, isError: true)
        }
    }

    func clearTrafficStats() {
        withAnimation(.easeOut(duration: 0.15)) {
            trafficApps = []
            recentFlows = []
            selectedAppId = nil
            stableRowOrder = []
        }
        pendingClearTrafficOnStart = true
        showToast("Traffic stats cleared", isError: false)

        let sendClear: (NETunnelProviderSession) -> Void = { [weak self] session in
            guard let payload = "CLEAR_TRAFFIC".data(using: .utf8) else { return }
            do {
                try session.sendProviderMessage(payload) { [weak self] resp in
                    let ack = resp.flatMap { String(data: $0, encoding: .utf8) } ?? ""
                    DispatchQueue.main.async {
                        if ack == "OK" {
                            self?.pendingClearTrafficOnStart = false
                        } else {
                            self?.showToast("Failed to clear extension traffic stats", isError: true)
                        }
                    }
                }
            } catch {
                DispatchQueue.main.async {
                    self?.showToast("Clear traffic IPC failed: \(error.localizedDescription)", isError: true)
                }
            }
        }

        if let mgr = cachedManager {
            if mgr.connection.status == .connected,
               let session = mgr.connection as? NETunnelProviderSession {
                sendClear(session)
            }
            return
        }
        NETransparentProxyManager.loadAllFromPreferences { [weak self] managers, _ in
            if let mgr = managers?.first(where: {
                ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == guiExtensionBundleID
            }) {
                DispatchQueue.main.async { self?.cachedManager = mgr }
                if mgr.connection.status == .connected,
                   let session = mgr.connection as? NETunnelProviderSession {
                    sendClear(session)
                }
            }
        }
    }

    // MARK: - Settings & YAML Sync

    func addBypassCidr() {
        let trimmed = newBypassCidr.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        let parts = trimmed.split(separator: "/", omittingEmptySubsequences: false)
        let host = String(parts[0])
        let ip = Self.ipInfo(for: host)
        guard ip.isIp, parts.count <= 2 else {
            showToast("Invalid CIDR '\(trimmed)'", isError: true)
            return
        }
        if parts.count == 2 {
            let maxPrefix = ip.isV6 ? 128 : 32
            guard let prefix = Int(parts[1]), prefix >= 1 && prefix <= maxPrefix else {
                showToast("Invalid CIDR prefix in '\(trimmed)' (must be 1-\(maxPrefix))", isError: true)
                return
            }
        }
        if !bypassCidrs.contains(trimmed) {
            bypassCidrs.append(trimmed)
            bypassCidrs.sort()
        }
        newBypassCidr = ""
        syncStructuredFieldsIntoYaml()
    }

    func removeBypassCidr(_ cidr: String) {
        bypassCidrs.removeAll { $0 == cidr }
        syncStructuredFieldsIntoYaml()
    }

    func openConfigFile() {
        let panel = NSOpenPanel()
        panel.title = "Import rfor YAML Configuration"
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        if panel.runModal() == .OK, let url = panel.url {
            do {
                let loaded = try String(contentsOf: url, encoding: .utf8)
                if let modeErr = validateRforAppNeModeConfig(loaded) {
                    showToast(modeErr, isError: true)
                    return
                }
                yamlText = loaded
                configPath = url.path
                parseFieldsFromYaml()
                showToast("Imported \(url.lastPathComponent)", isError: false)
            } catch {
                showToast("Failed to read file: \(error.localizedDescription)", isError: true)
            }
        }
    }

    @discardableResult
    func saveConfigToDisk() -> Bool {
        if let validationErr = validateRforAppNeModeConfig(yamlText) {
            showToast(validationErr, isError: true)
            return false
        }
        do {
            try yamlText.write(toFile: configPath, atomically: true, encoding: .utf8)
            try? FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: configPath)
            return true
        } catch {
            showToast("Failed to save config: \(error.localizedDescription)", isError: true)
            return false
        }
    }

    private static func stripUnquotedYamlComment(_ raw: String) -> String {
        var inSingle = false
        var inDouble = false
        var escaped = false
        var result = ""
        for ch in raw {
            if escaped {
                result.append(ch)
                escaped = false
                continue
            }
            if ch == "\\" && inDouble {
                result.append(ch)
                escaped = true
                continue
            }
            if ch == "'" && !inDouble {
                inSingle.toggle()
                result.append(ch)
                continue
            }
            if ch == "\"" && !inSingle {
                inDouble.toggle()
                result.append(ch)
                continue
            }
            if ch == "#" && !inSingle && !inDouble {
                break
            }
            result.append(ch)
        }
        return result.trimmingCharacters(in: .whitespaces)
    }

    private static func normalizePortToken(_ raw: String) -> String {
        let stripped = raw
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .trimmingCharacters(in: CharacterSet(charactersIn: "\"'"))
        if stripped.contains(":") && !stripped.contains("-") {
            let parts = stripped.split(separator: ":", omittingEmptySubsequences: false)
            if parts.count == 2 {
                let a = parts[0].trimmingCharacters(in: .whitespaces)
                let b = parts[1].trimmingCharacters(in: .whitespaces)
                return "\(a)-\(b)"
            }
        }
        if stripped.contains("-") && !stripped.contains(":") {
            let parts = stripped.split(separator: "-", omittingEmptySubsequences: false)
            if parts.count == 2 {
                let a = parts[0].trimmingCharacters(in: .whitespaces)
                let b = parts[1].trimmingCharacters(in: .whitespaces)
                return "\(a)-\(b)"
            }
        }
        return stripped
    }

    func parseFieldsFromYaml() {
        allowlist = extractYamlList(yaml: yamlText, section: "traffic-intercept", key: "app-allowlist")
        blocklist = extractYamlList(yaml: yamlText, section: "traffic-intercept", key: "app-blocklist")
        bypassCidrs = extractYamlList(yaml: yamlText, section: "traffic-intercept", key: "bypass-cidrs")

        let parsedPorts = extractYamlList(yaml: yamlText, section: "traffic-intercept", key: "ports")
            .map(Self.normalizePortToken)
            .filter { !$0.isEmpty }
        interceptPorts = parsedPorts.joined(separator: ", ")

        var explicitAppFilterMode: AppFilterMode? = nil
        var foundUdpEnabled: Bool? = nil
        var foundUdpEnableAlias: Bool? = nil
        var foundDnsDropNxdomain: Bool? = nil
        var foundProxyUrl: String? = nil
        var section = ""
        var inProxyOutbound = false

        for line in yamlText.components(separatedBy: .newlines) {
            let clean = Self.stripUnquotedYamlComment(line)
            if clean.isEmpty { continue }
            let indent = line.prefix { $0 == " " }.count
            if indent == 0 {
                inProxyOutbound = false
                if clean.hasSuffix(":") {
                    section = String(clean.dropLast()).trimmingCharacters(in: .whitespaces)
                } else {
                    section = ""
                    if clean.hasPrefix("udp-enabled:") {
                        let v = clean.dropFirst("udp-enabled:".count)
                            .trimmingCharacters(in: .whitespaces)
                            .trimmingCharacters(in: CharacterSet(charactersIn: "\"'"))
                            .lowercased()
                        foundUdpEnabled = (v != "false")
                    } else if clean.hasPrefix("udp-enable:") {
                        let v = clean.dropFirst("udp-enable:".count)
                            .trimmingCharacters(in: .whitespaces)
                            .trimmingCharacters(in: CharacterSet(charactersIn: "\"'"))
                            .lowercased()
                        foundUdpEnableAlias = (v != "false")
                    }
                }
                continue
            }

            if section == "drop-reply" && clean.hasPrefix("dns:") {
                let v = clean.dropFirst("dns:".count)
                    .trimmingCharacters(in: .whitespaces)
                    .trimmingCharacters(in: CharacterSet(charactersIn: "\"'"))
                    .lowercased()
                foundDnsDropNxdomain = (v == "nxdomain")
            } else if section == "traffic-intercept" && clean.hasPrefix("app-filter-mode:") {
                let v = clean.dropFirst("app-filter-mode:".count)
                    .trimmingCharacters(in: .whitespaces)
                    .trimmingCharacters(in: CharacterSet(charactersIn: "\"'"))
                    .lowercased()
                if v == "allowlist" || v == "allowlist-only" {
                    explicitAppFilterMode = .allowlistMode
                } else if v == "blocklist" || v == "blocklist-only" || v == "all" {
                    explicitAppFilterMode = .blocklistOnly
                }
            } else if section == "outbounds" {
                var rest = clean
                if rest.hasPrefix("- ") {
                    inProxyOutbound = false
                    rest = String(rest.dropFirst(2)).trimmingCharacters(in: .whitespaces)
                }
                if rest.hasPrefix("name:") {
                    let name = String(rest.dropFirst("name:".count))
                        .trimmingCharacters(in: .whitespaces)
                        .trimmingCharacters(in: CharacterSet(charactersIn: "\"'"))
                    inProxyOutbound = (name == "PROXY")
                } else if inProxyOutbound && rest.hasPrefix("url:") {
                    let u = String(rest.dropFirst("url:".count))
                        .trimmingCharacters(in: .whitespaces)
                        .trimmingCharacters(in: CharacterSet(charactersIn: "\"'"))
                    if !u.isEmpty && u.lowercased() != "null" && u != "~" {
                        foundProxyUrl = u
                    }
                }
            }
        }
        // Align defaults with Rust `src/settings.rs`: udp-enabled defaults to true, drop-reply.dns to silent.
        udpEnabled = foundUdpEnabled ?? foundUdpEnableAlias ?? true
        dnsDropNxdomain = foundDnsDropNxdomain ?? false
        upstreamProxyUrl = foundProxyUrl ?? ""
        appMode = explicitAppFilterMode ?? (allowlist.isEmpty ? .blocklistOnly : .allowlistMode)
        parseOutboundsAndRulesFromYaml()
    }

    // MARK: - Domain / IP Routing Rules Engine

    static func extractHost(from target: String) -> String {
        var s = target.trimmingCharacters(in: .whitespacesAndNewlines)
        if s.hasPrefix("[") {
            if let endBracket = s.firstIndex(of: "]") {
                s = String(s[s.index(after: s.startIndex)..<endBracket])
            }
        } else {
            // Strip trailing :port if present (and not a bare IPv6 address)
            let colonCount = s.filter { $0 == ":" }.count
            if colonCount == 1, let idx = s.lastIndex(of: ":") {
                let portPart = s[s.index(after: idx)...]
                if !portPart.isEmpty && portPart.allSatisfy({ $0.isNumber }) {
                    s = String(s[..<idx])
                }
            }
        }
        while s.hasSuffix(".") {
            s.removeLast()
        }
        return s.lowercased()
    }

    static func ipInfo(for host: String) -> (isIp: Bool, isV6: Bool) {
        var addr4 = in_addr()
        if inet_pton(AF_INET, host, &addr4) == 1 {
            return (true, false)
        }
        var addr6 = in6_addr()
        if inet_pton(AF_INET6, host, &addr6) == 1 {
            return (true, true)
        }
        return (false, false)
    }

    static func suggestedSuffix(for host: String) -> String? {
        let h = host.lowercased()
        guard !h.isEmpty, !ipInfo(for: h).isIp else { return nil }
        let labels = h.split(separator: ".").map(String.init)
        guard labels.count >= 3 else { return nil }
        let multiPartTLDs: Set<String> = [
            "co.uk", "org.uk", "ac.uk", "gov.uk",
            "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn",
            "com.hk", "com.tw", "co.jp", "ne.jp", "or.jp",
            "com.au", "com.sg", "com.br", "co.kr"
        ]
        let lastTwo = "\(labels[labels.count - 2]).\(labels[labels.count - 1])"
        if multiPartTLDs.contains(lastTwo) {
            guard labels.count >= 4 else { return nil }
            return labels.suffix(3).joined(separator: ".")
        }
        return lastTwo
    }

    func parseOutboundsAndRulesFromYaml() {
        let lines = yamlText.components(separatedBy: .newlines)
        var parsedOutbounds: [String] = []
        var parsedRules: [RoutingRuleEntry] = []
        var parsedDefault = "DIRECT"

        var section = ""
        for line in lines {
            let trimmed = Self.stripUnquotedYamlComment(line)
            if trimmed.isEmpty { continue }
            let indent = line.prefix { $0 == " " }.count
            if indent == 0 && !trimmed.hasPrefix("- ") {
                if trimmed.hasSuffix(":") {
                    section = String(trimmed.dropLast()).trimmingCharacters(in: .whitespaces)
                } else {
                    section = ""
                }
                continue
            }

            if section == "outbounds" {
                var rest = trimmed
                if rest.hasPrefix("- ") {
                    rest = String(rest.dropFirst(2)).trimmingCharacters(in: .whitespaces)
                }
                if rest.hasPrefix("name:") {
                    let name = String(rest.dropFirst("name:".count))
                        .trimmingCharacters(in: .whitespaces)
                        .trimmingCharacters(in: CharacterSet(charactersIn: "\"'"))
                    if !name.isEmpty && !parsedOutbounds.contains(name) {
                        parsedOutbounds.append(name)
                    }
                }
            } else if section == "rules", trimmed.hasPrefix("- ") {
                let raw = String(trimmed.dropFirst(2))
                    .trimmingCharacters(in: .whitespaces)
                    .trimmingCharacters(in: CharacterSet(charactersIn: "\"'"))
                let parts = raw.split(separator: ",", omittingEmptySubsequences: false)
                    .map { $0.trimmingCharacters(in: .whitespaces) }
                guard parts.count >= 2 else { continue }
                let rType = parts[0].uppercased()
                let rTarget = parts[parts.count - 1]
                guard !rTarget.isEmpty else { continue }
                if rType == "DEFAULT" {
                    parsedDefault = rTarget
                } else {
                    let rPattern = parts.count > 2
                        ? parts[1..<(parts.count - 1)].joined(separator: ",")
                        : ""
                    parsedRules.append(RoutingRuleEntry(type: rType, pattern: rPattern, target: rTarget))
                }
            }
        }

        if parsedOutbounds.isEmpty {
            parsedOutbounds = ["PROXY", "DIRECT", "DROP"]
        }
        // Keep familiar primary ordering (PROXY, DIRECT, DROP first if present, then any custom outbounds)
        var ordered: [String] = []
        for preferred in ["PROXY", "DIRECT", "DROP"] where parsedOutbounds.contains(preferred) {
            ordered.append(preferred)
        }
        for name in parsedOutbounds where !ordered.contains(name) {
            ordered.append(name)
        }
        outboundNames = ordered
        defaultRouteTarget = parsedDefault
        routingRules = parsedRules
    }

    @discardableResult
    func syncRulesIntoYaml(applyLive: Bool = true) -> Bool {
        var rendered = ["rules:", "  - DEFAULT,,\(defaultRouteTarget)"]
        for rule in routingRules {
            rendered.append("  - \(rule.yamlLine)")
        }

        var lines = yamlText.components(separatedBy: .newlines)
        var secStart: Int? = nil
        var secEnd = lines.count
        for (i, line) in lines.enumerated() {
            let trimmed = Self.stripUnquotedYamlComment(line)
            let indent = line.prefix { $0 == " " }.count
            if indent == 0 && !trimmed.isEmpty && !trimmed.hasPrefix("- ") {
                if secStart != nil {
                    secEnd = i
                    break
                }
                if trimmed == "rules:" || trimmed.hasPrefix("rules:") {
                    secStart = i
                }
            }
        }

        if let start = secStart {
            lines.replaceSubrange(start..<secEnd, with: rendered)
        } else {
            if let last = lines.last, !last.trimmingCharacters(in: .whitespaces).isEmpty {
                lines.append("")
            }
            lines.append(contentsOf: rendered)
        }

        yamlText = lines.joined(separator: "\n")
        let saved = saveConfigToDisk()
        if applyLive {
            hotReloadRunningExtension(fallbackOnError: false, savedDiskOverride: saved)
        }
        return saved
    }

    /// Finds the highest-priority explicit rule currently matching `host` (if any).
    func matchingRule(forHost rawHost: String) -> RoutingRuleEntry? {
        let host = Self.extractHost(from: rawHost)
        guard !host.isEmpty else { return nil }
        let ip = Self.ipInfo(for: host)
        if ip.isIp {
            let cidr = ip.isV6 ? "\(host)/128" : "\(host)/32"
            return routingRules.first {
                $0.type.uppercased() == "IP-CIDR" && $0.pattern.lowercased() == cidr
            }
        }
        // 1. Exact DOMAIN match
        if let exact = routingRules.first(where: {
            $0.type.uppercased() == "DOMAIN" && $0.pattern.lowercased() == host
        }) {
            return exact
        }
        // 2. Longest DOMAIN-SUFFIX match
        let suffixMatches = routingRules.filter { rule in
            guard rule.type.uppercased() == "DOMAIN-SUFFIX" else { return false }
            let pat = rule.pattern.lowercased()
            return !pat.isEmpty && (host == pat || host.hasSuffix(".\(pat)"))
        }
        if let best = suffixMatches.max(by: { $0.pattern.count < $1.pattern.count }) {
            return best
        }
        // 3. DOMAIN-KEYWORD match
        if let kw = routingRules.first(where: {
            $0.type.uppercased() == "DOMAIN-KEYWORD" && !$0.pattern.isEmpty && host.contains($0.pattern.lowercased())
        }) {
            return kw
        }
        return nil
    }

    func effectiveAction(for flow: RecentFlowEntryDTO) -> (label: String, isCustomRule: Bool) {
        if flow.action == "BYPASS_APP" || flow.action == "BYPASS_CIDR" || flow.action == "BYPASS_PORT" {
            return (flow.action, false)
        }
        if let rule = matchingRule(forHost: flow.target) {
            return (rule.target, true)
        }
        let current = flow.outbound.isEmpty ? flow.action : flow.outbound
        return (current, false)
    }

    /// Cycles the target of a clicked Recent Connection through available outbounds (e.g. DIRECT -> PROXY -> DROP -> DIRECT).
    func cycleConnectionTarget(for flow: RecentFlowEntryDTO) {
        let host = Self.extractHost(from: flow.target)
        guard !host.isEmpty else { return }
        let choices = outboundNames.isEmpty ? ["PROXY", "DIRECT", "DROP"] : outboundNames
        let current = effectiveAction(for: flow).label
        let nextTarget: String
        if let idx = choices.firstIndex(of: current) {
            nextTarget = choices[(idx + 1) % choices.count]
        } else {
            nextTarget = choices.first ?? "PROXY"
        }
        setRouteTarget(forHost: host, useSuffix: false, target: nextTarget)
    }

    func setRouteTarget(forHost rawHost: String, useSuffix: Bool, target: String) {
        let host = Self.extractHost(from: rawHost)
        guard !host.isEmpty else { return }
        let ip = Self.ipInfo(for: host)
        let ruleType: String
        let pattern: String
        if ip.isIp {
            ruleType = "IP-CIDR"
            pattern = ip.isV6 ? "\(host)/128" : "\(host)/32"
        } else if useSuffix {
            ruleType = "DOMAIN-SUFFIX"
            pattern = Self.suggestedSuffix(for: host) ?? host
        } else {
            ruleType = "DOMAIN"
            pattern = host
        }

        if let idx = routingRules.firstIndex(where: {
            $0.type.uppercased() == ruleType && $0.pattern.lowercased() == pattern.lowercased()
        }) {
            routingRules[idx].target = target
        } else {
            routingRules.insert(RoutingRuleEntry(type: ruleType, pattern: pattern, target: target), at: 0)
        }
        if syncRulesIntoYaml(applyLive: true) {
            let displayPat = (ruleType == "DOMAIN-SUFFIX") ? "*.\(pattern)" : pattern
            showToast("\(displayPat) → \(target)", isError: false)
        }
    }

    func removeCustomRule(forHost rawHost: String) {
        guard let rule = matchingRule(forHost: rawHost) else { return }
        routingRules.removeAll { $0.id == rule.id }
        if syncRulesIntoYaml(applyLive: true) {
            showToast("Removed rule for \(rule.pattern)", isError: false)
        }
    }

    func addRoutingRule(type: RoutingRuleMatchType, rawPattern: String, target: String) {
        var pat = rawPattern.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !pat.isEmpty else { return }
        if type == .domain || type == .domainSuffix {
            pat = Self.extractHost(from: pat)
            if pat.hasPrefix("*.") {
                pat = String(pat.dropFirst(2))
            }
        } else if type == .ipCidr && !pat.contains("/") {
            let ip = Self.ipInfo(for: pat)
            if ip.isIp {
                pat = ip.isV6 ? "\(pat)/128" : "\(pat)/32"
            }
        } else if type == .geosite && !pat.contains(":") {
            pat = "geosite.dat:\(pat.lowercased())"
        } else if type == .geoip && !pat.contains(":") {
            pat = "geoip.dat:\(pat.lowercased())"
        }
        guard !pat.isEmpty else { return }

        if let idx = routingRules.firstIndex(where: {
            $0.type.uppercased() == type.rawValue && $0.pattern.lowercased() == pat.lowercased()
        }) {
            routingRules[idx].target = target
        } else {
            routingRules.insert(RoutingRuleEntry(type: type.rawValue, pattern: pat, target: target), at: 0)
        }
        if syncRulesIntoYaml(applyLive: true) {
            showToast("\(pat) → \(target)", isError: false)
        }
    }

    func updateRoutingRuleTarget(id: UUID, target: String) {
        guard let idx = routingRules.firstIndex(where: { $0.id == id }) else { return }
        let pat = routingRules[idx].pattern
        routingRules[idx].target = target
        if syncRulesIntoYaml(applyLive: true) {
            showToast("\(pat) → \(target)", isError: false)
        }
    }

    func removeRoutingRule(id: UUID) {
        let pat = routingRules.first(where: { $0.id == id })?.pattern ?? "rule"
        routingRules.removeAll { $0.id == id }
        if syncRulesIntoYaml(applyLive: true) {
            showToast("Removed \(pat)", isError: false)
        }
    }

    func setDefaultRouteTarget(_ target: String) {
        guard defaultRouteTarget != target else { return }
        defaultRouteTarget = target
        if syncRulesIntoYaml(applyLive: true) {
            showToast("Default route → \(target)", isError: false)
        }
    }

    func syncAppListsIntoYaml() {
        let modeScalar = (appMode == .allowlistMode) ? "allowlist" : "blocklist"
        let effectiveAllow = (appMode == .allowlistMode) ? allowlist : []
        yamlText = upsertNestedScalar(yaml: yamlText, section: "traffic-intercept", key: "app-filter-mode", value: modeScalar)
        yamlText = upsertNestedList(yaml: yamlText, section: "traffic-intercept", key: "app-allowlist", values: effectiveAllow)
        yamlText = upsertNestedList(yaml: yamlText, section: "traffic-intercept", key: "app-blocklist", values: blocklist)
    }

    func portsCover(_ targetPort: Int) -> Bool {
        let tokens = interceptPorts
            .split(separator: ",")
            .map { Self.normalizePortToken(String($0)) }
            .filter { !$0.isEmpty }
        if tokens.isEmpty {
            return true // Empty Ports list intercepts all ports.
        }
        for tok in tokens {
            if let single = Int(tok), single == targetPort {
                return true
            }
            if tok.contains("-") {
                let parts = tok.split(separator: "-", omittingEmptySubsequences: false)
                if parts.count == 2,
                   let a = Int(parts[0].trimmingCharacters(in: .whitespaces)),
                   let b = Int(parts[1].trimmingCharacters(in: .whitespaces)),
                   a >= 1 && a <= b {
                    if targetPort >= a && targetPort <= b {
                        return true
                    }
                }
            }
        }
        return false
    }

    func ensurePortIncluded(_ port: Int) {
        guard !portsCover(port) else { return }
        let trimmed = interceptPorts.trimmingCharacters(in: .whitespacesAndNewlines)
        interceptPorts = trimmed.isEmpty ? "\(port)" : "\(port), \(trimmed)"
        syncStructuredFieldsIntoYaml()
    }

    func handleUdpToggleChanged(_ enabled: Bool) {
        if enabled && !portsCover(53) {
            ensurePortIncluded(53)
            showToast("Added port 53 to Ports for UDP DNS interception", isError: false)
        } else {
            syncStructuredFieldsIntoYaml()
        }
    }

    func syncStructuredFieldsIntoYaml() {
        syncAppListsIntoYaml()
        yamlText = upsertNestedList(yaml: yamlText, section: "traffic-intercept", key: "bypass-cidrs", values: bypassCidrs)
        yamlText = upsertTopLevelScalar(yaml: yamlText, key: "udp-enabled", value: udpEnabled ? "true" : "false")
        yamlText = upsertNestedScalar(yaml: yamlText, section: "drop-reply", key: "dns", value: dnsDropNxdomain ? "nxdomain" : "silent")

        let portTokens = interceptPorts
            .split(separator: ",")
            .map { Self.normalizePortToken(String($0)) }
            .filter { !$0.isEmpty }
        let portsFlow = portTokens.isEmpty
            ? "[]"
            : "[\(portTokens.map { Int($0) != nil ? $0 : "\"\($0.replacingOccurrences(of: "\"", with: "\\\""))\"" }.joined(separator: ", "))]"
        yamlText = upsertNestedFlowList(yaml: yamlText, section: "traffic-intercept", key: "ports", flowValue: portsFlow)

        let trimmedUrl = upstreamProxyUrl.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmedUrl.isEmpty {
            var lines = yamlText.components(separatedBy: .newlines)
            var inOutbounds = false
            var inProxyOutbound = false
            var proxyIndent = 2
            var inserted = false
            for i in 0..<lines.count {
                let clean = Self.stripUnquotedYamlComment(lines[i])
                if clean.isEmpty { continue }
                let indent = lines[i].prefix { $0 == " " }.count
                if indent == 0 && !clean.hasPrefix("- ") {
                    if inProxyOutbound && !inserted {
                        lines.insert(String(repeating: " ", count: proxyIndent + 2) + "url: \(trimmedUrl)", at: i)
                        inserted = true
                        break
                    }
                    inOutbounds = (clean == "outbounds:")
                    inProxyOutbound = false
                    continue
                }
                guard inOutbounds else { continue }
                var rest = clean
                let isItemStart = rest.hasPrefix("- ")
                if isItemStart {
                    if inProxyOutbound && !inserted {
                        lines.insert(String(repeating: " ", count: proxyIndent + 2) + "url: \(trimmedUrl)", at: i)
                        inserted = true
                        break
                    }
                    rest = String(rest.dropFirst(2)).trimmingCharacters(in: .whitespaces)
                }
                if rest.hasPrefix("name:") {
                    let name = String(rest.dropFirst("name:".count))
                        .trimmingCharacters(in: .whitespaces)
                        .trimmingCharacters(in: CharacterSet(charactersIn: "\"'"))
                    inProxyOutbound = (name == "PROXY")
                    if inProxyOutbound { proxyIndent = indent }
                } else if inProxyOutbound && rest.hasPrefix("url:") {
                    lines[i] = String(repeating: " ", count: proxyIndent + 2) + "url: \(trimmedUrl)"
                    inserted = true
                    break
                }
            }
            if inProxyOutbound && !inserted {
                lines.append(String(repeating: " ", count: proxyIndent + 2) + "url: \(trimmedUrl)")
            }
            yamlText = lines.joined(separator: "\n")
        } else {
            // Clearing Upstream Proxy URL removes the `url:` line from the `PROXY` outbound.
            var lines = yamlText.components(separatedBy: .newlines)
            var inOutbounds = false
            var inProxyOutbound = false
            var removeIndices: [Int] = []
            for i in 0..<lines.count {
                let clean = Self.stripUnquotedYamlComment(lines[i])
                if clean.isEmpty { continue }
                let indent = lines[i].prefix { $0 == " " }.count
                if indent == 0 && !clean.hasPrefix("- ") {
                    inOutbounds = (clean == "outbounds:")
                    inProxyOutbound = false
                    continue
                }
                guard inOutbounds else { continue }
                var rest = clean
                if rest.hasPrefix("- ") {
                    inProxyOutbound = false
                    rest = String(rest.dropFirst(2)).trimmingCharacters(in: .whitespaces)
                }
                if rest.hasPrefix("name:") {
                    let name = String(rest.dropFirst("name:".count))
                        .trimmingCharacters(in: .whitespaces)
                        .trimmingCharacters(in: CharacterSet(charactersIn: "\"'"))
                    inProxyOutbound = (name == "PROXY")
                } else if inProxyOutbound && rest.hasPrefix("url:") {
                    removeIndices.append(i)
                }
            }
            for idx in removeIndices.reversed() {
                lines.remove(at: idx)
            }
            yamlText = lines.joined(separator: "\n")
        }
    }

    private func extractYamlList(yaml: String, section: String, key: String) -> [String] {
        let lines = yaml.components(separatedBy: .newlines)
        var out: [String] = []
        var inSection = false
        var inKey = false
        var keyIndent = 0
        for line in lines {
            let trimmed = Self.stripUnquotedYamlComment(line)
            if trimmed.isEmpty { continue }
            let indent = line.prefix { $0 == " " }.count
            if indent == 0 && !trimmed.hasPrefix("- ") {
                inSection = (trimmed == "\(section):")
                inKey = false
                continue
            }
            if !inSection { continue }
            if inKey {
                if indent >= keyIndent && trimmed.hasPrefix("- ") {
                    let val = String(trimmed.dropFirst(2))
                        .trimmingCharacters(in: .whitespaces)
                        .trimmingCharacters(in: CharacterSet(charactersIn: "\"'"))
                    if !val.isEmpty { out.append(val) }
                    continue
                } else {
                    inKey = false
                }
            }
            if trimmed.hasPrefix("\(key):") {
                let rest = String(trimmed.dropFirst(key.count + 1)).trimmingCharacters(in: .whitespaces)
                if rest.hasPrefix("[") && rest.hasSuffix("]") {
                    for tok in String(rest.dropFirst().dropLast()).split(separator: ",") {
                        let v = tok.trimmingCharacters(in: .whitespaces)
                            .trimmingCharacters(in: CharacterSet(charactersIn: "\"'"))
                        if !v.isEmpty { out.append(v) }
                    }
                } else if rest.isEmpty {
                    inKey = true
                    keyIndent = indent
                }
            }
        }
        return out
    }

    private func upsertNestedFlowList(yaml: String, section: String, key: String, flowValue: String) -> String {
        var lines = yaml.components(separatedBy: .newlines)
        var sectionStart: Int? = nil
        var sectionEnd = lines.count
        for (i, line) in lines.enumerated() {
            let trimmed = Self.stripUnquotedYamlComment(line)
            let indent = line.prefix { $0 == " " }.count
            if indent == 0 && !trimmed.isEmpty && !trimmed.hasPrefix("- ") {
                if sectionStart != nil { sectionEnd = i; break }
                if trimmed == "\(section):" { sectionStart = i }
            }
        }
        let rendered = ["  \(key): \(flowValue)"]
        guard let start = sectionStart else {
            lines.append("\(section):")
            lines.append(contentsOf: rendered)
            return lines.joined(separator: "\n")
        }
        var keyStart: Int? = nil
        var keyEnd = start + 1
        var keyIndent = 2
        for i in (start + 1)..<sectionEnd {
            let trimmed = Self.stripUnquotedYamlComment(lines[i])
            let indent = lines[i].prefix { $0 == " " }.count
            if keyStart != nil {
                if !trimmed.isEmpty && (indent < keyIndent || (indent == keyIndent && !trimmed.hasPrefix("- "))) {
                    keyEnd = i
                    break
                }
                keyEnd = i + 1
            } else if trimmed.hasPrefix("\(key):") {
                keyStart = i
                keyIndent = indent
                keyEnd = i + 1
            }
        }
        if let ks = keyStart {
            lines.replaceSubrange(ks..<keyEnd, with: rendered)
        } else {
            lines.insert(contentsOf: rendered, at: sectionEnd)
        }
        return lines.joined(separator: "\n")
    }

    private func upsertTopLevelScalar(yaml: String, key: String, value: String) -> String {
        var lines = yaml.components(separatedBy: .newlines)
        for i in 0..<lines.count {
            let indent = lines[i].prefix { $0 == " " }.count
            if indent == 0 && lines[i].trimmingCharacters(in: .whitespaces).hasPrefix("\(key):") {
                lines[i] = "\(key): \(value)"
                return lines.joined(separator: "\n")
            }
        }
        lines.insert("\(key): \(value)", at: 0)
        return lines.joined(separator: "\n")
    }

    private func upsertNestedScalar(yaml: String, section: String, key: String, value: String) -> String {
        var lines = yaml.components(separatedBy: .newlines)
        var secStart: Int? = nil
        var secEnd = lines.count
        for (i, line) in lines.enumerated() {
            let t = line.trimmingCharacters(in: .whitespaces)
            let indent = line.prefix { $0 == " " }.count
            if indent == 0 && !t.isEmpty && !t.hasPrefix("#") {
                if secStart != nil { secEnd = i; break }
                if t == "\(section):" { secStart = i }
            }
        }
        guard let start = secStart else {
            lines.append("\(section):")
            lines.append("  \(key): \(value)")
            return lines.joined(separator: "\n")
        }
        for i in (start + 1)..<secEnd {
            if lines[i].trimmingCharacters(in: .whitespaces).hasPrefix("\(key):") {
                lines[i] = "  \(key): \(value)"
                return lines.joined(separator: "\n")
            }
        }
        lines.insert("  \(key): \(value)", at: secEnd)
        return lines.joined(separator: "\n")
    }

    private func upsertNestedList(yaml: String, section: String, key: String, values: [String]) -> String {
        var lines = yaml.components(separatedBy: .newlines)
        var sectionStart: Int? = nil
        var sectionEnd = lines.count
        for (i, line) in lines.enumerated() {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            let indent = line.prefix { $0 == " " }.count
            if indent == 0 && !trimmed.isEmpty && !trimmed.hasPrefix("#") {
                if sectionStart != nil { sectionEnd = i; break }
                if trimmed == "\(section):" { sectionStart = i }
            }
        }
        let rendered: [String] = values.isEmpty
            ? ["  \(key): []"]
            : ["  \(key):"] + values.map { "    - \"\($0.replacingOccurrences(of: "\"", with: "\\\""))\"" }
        guard let start = sectionStart else {
            lines.append("\(section):")
            lines.append("  mode: auto")
            lines.append(contentsOf: rendered)
            return lines.joined(separator: "\n")
        }
        var keyStart: Int? = nil
        var keyEnd = start + 1
        var keyIndent = 2
        for i in (start + 1)..<sectionEnd {
            let trimmed = Self.stripUnquotedYamlComment(lines[i])
            let indent = lines[i].prefix { $0 == " " }.count
            if keyStart != nil {
                if !trimmed.isEmpty && (indent < keyIndent || (indent == keyIndent && !trimmed.hasPrefix("- "))) {
                    keyEnd = i
                    break
                }
                keyEnd = i + 1
            } else if trimmed.hasPrefix("\(key):") {
                keyStart = i
                keyIndent = indent
                keyEnd = i + 1
            }
        }
        if let ks = keyStart {
            lines.replaceSubrange(ks..<keyEnd, with: rendered)
        } else {
            lines.insert(contentsOf: rendered, at: sectionEnd)
        }
        return lines.joined(separator: "\n")
    }

    // MARK: - Extension & Tunnel Lifecycle

    func refreshExtensionState() {
        let extPlistUrl = URL(fileURLWithPath: Bundle.main.bundlePath)
            .appendingPathComponent("Contents/Library/SystemExtensions/\(guiExtensionBundleID).systemextension/Contents/Info.plist")
        let expectedVersion: String? = {
            guard let dict = NSDictionary(contentsOf: extPlistUrl),
                  let shortVer = dict["CFBundleShortVersionString"] as? String,
                  let buildVer = dict["CFBundleVersion"] as? String else { return nil }
            return "(\(shortVer)/\(buildVer))"
        }()

        DispatchQueue.global(qos: .utility).async {
            let proc = Process()
            proc.executableURL = URL(fileURLWithPath: "/usr/bin/systemextensionsctl")
            proc.arguments = ["list"]
            let pipe = Pipe()
            proc.standardOutput = pipe
            proc.standardError = Pipe()
            if (try? proc.run()) != nil {
                proc.waitUntilExit()
                let output = String(data: pipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
                let active = output
                    .components(separatedBy: .newlines)
                    .contains { line in
                        guard line.contains(guiExtensionBundleID),
                              line.contains("[activated enabled]") else { return false }
                        if let ver = expectedVersion {
                            return line.contains(ver)
                        }
                        return true
                    }
                DispatchQueue.main.async { self.extensionEnabled = active }
            }
        }
    }

    func activateExtension() {
        let delegate = GuiExtDelegate { [weak self] msg, enabled in
            DispatchQueue.main.async {
                if let enabled = enabled { self?.extensionEnabled = enabled }
                self?.showToast(msg, isError: enabled == false)
                self?.refreshExtensionState()
            }
        }
        extDelegate = delegate
        let req = OSSystemExtensionRequest.activationRequest(
            forExtensionWithIdentifier: guiExtensionBundleID,
            queue: .main
        )
        req.delegate = delegate
        OSSystemExtensionManager.shared.submitRequest(req)
    }

    // MARK: - Geo Database Management (Local Updatable Dir > App Bundle Built-in)

    var geoUserDirURL: URL {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? URL(fileURLWithPath: NSHomeDirectory()).appendingPathComponent("Library/Application Support")
        return base.appendingPathComponent("rfor/geo", isDirectory: true)
    }

    var bundledGeoDirURL: URL {
        URL(fileURLWithPath: Bundle.main.bundlePath)
            .appendingPathComponent("Contents/Library/SystemExtensions/\(guiExtensionBundleID).systemextension/Contents/Resources", isDirectory: true)
    }

    private func makeProviderConfig(yaml: String) -> [String: Any] {
        [
            "config_yaml": yaml,
            "geo_user_dir": geoUserDirURL.path,
        ]
    }

    func refreshGeoStatus() {
        let fm = FileManager.default
        let userSite = geoUserDirURL.appendingPathComponent("geosite.dat")
        let userIp = geoUserDirURL.appendingPathComponent("geoip.dat")
        if fm.fileExists(atPath: userSite.path) || fm.fileExists(atPath: userIp.path) {
            let attrs = (try? fm.attributesOfItem(atPath: userSite.path)) ?? (try? fm.attributesOfItem(atPath: userIp.path))
            if let mdate = attrs?[.modificationDate] as? Date {
                let fmt = DateFormatter()
                fmt.dateFormat = "yyyy-MM-dd"
                geoStatusText = "Updated (\(fmt.string(from: mdate)))"
            } else {
                geoStatusText = "Local override"
            }
            return
        }
        let bundledSite = bundledGeoDirURL.appendingPathComponent("geosite.dat")
        if fm.fileExists(atPath: bundledSite.path) {
            geoStatusText = "Built-in"
        } else {
            geoStatusText = "Not found"
        }
    }

    func revealGeoDirectory() {
        try? FileManager.default.createDirectory(
            at: geoUserDirURL,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        NSWorkspace.shared.open(geoUserDirURL)
    }

    private static func downloadBoundedData(from url: URL, maxBytes: Int, timeout: TimeInterval = 30) throws -> Data {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.timeoutIntervalForRequest = timeout
        cfg.timeoutIntervalForResource = timeout
        let session = URLSession(configuration: cfg)
        defer { session.invalidateAndCancel() }

        let sem = DispatchSemaphore(value: 0)
        var outData: Data?
        var outResp: URLResponse?
        var outErr: Error?
        let task = session.dataTask(with: url) { data, resp, err in
            outData = data
            outResp = resp
            outErr = err
            sem.signal()
        }
        task.resume()
        if sem.wait(timeout: .now() + timeout + 2) == .timedOut {
            task.cancel()
            throw NSError(domain: "rfor.geo", code: -2, userInfo: [NSLocalizedDescriptionKey: "Download timed out for \(url.lastPathComponent)"])
        }
        if let err = outErr { throw err }
        if let http = outResp as? HTTPURLResponse, !(200...299).contains(http.statusCode) {
            throw NSError(domain: "rfor.geo", code: http.statusCode, userInfo: [NSLocalizedDescriptionKey: "HTTP \(http.statusCode) downloading \(url.lastPathComponent)"])
        }
        guard let data = outData else {
            throw NSError(domain: "rfor.geo", code: -3, userInfo: [NSLocalizedDescriptionKey: "Empty response for \(url.lastPathComponent)"])
        }
        guard data.count <= maxBytes else {
            throw NSError(domain: "rfor.geo", code: -4, userInfo: [NSLocalizedDescriptionKey: "\(url.lastPathComponent) exceeds size limit"])
        }
        return data
    }

    private static func sha256Hex(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    private static func writePrivateFileAtomically(_ data: Data, to dst: URL) throws {
        let fm = FileManager.default
        let tmp = dst.deletingLastPathComponent().appendingPathComponent(".\(dst.lastPathComponent).tmp.\(UUID().uuidString)")
        guard fm.createFile(atPath: tmp.path, contents: data, attributes: [.posixPermissions: 0o600]) else {
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(EIO), userInfo: [NSLocalizedDescriptionKey: "Failed to create \(tmp.lastPathComponent)"])
        }
        if Darwin.rename(tmp.path, dst.path) != 0 {
            let err = errno
            try? fm.removeItem(at: tmp)
            throw NSError(domain: NSPOSIXErrorDomain, code: Int(err), userInfo: [NSLocalizedDescriptionKey: "Failed to replace \(dst.lastPathComponent)"])
        }
    }

    func updateGeoDatabases() {
        guard !isUpdatingGeo else { return }
        isUpdatingGeo = true
        let destDir = geoUserDirURL
        let parentRforDir = destDir.deletingLastPathComponent()
        DispatchQueue.global(qos: .utility).async { [weak self] in
            guard let self = self else { return }
            let fm = FileManager.default
            do {
                let files: [(String, String, String)] = [
                    (
                        "geosite.dat",
                        "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat",
                        "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat.sha256sum"
                    ),
                    (
                        "geoip.dat",
                        "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat",
                        "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat.sha256sum"
                    ),
                ]
                // Download and SHA-256 verify BOTH databases before touching disk so failure never leaves half-updated files.
                var verified: [(String, Data)] = []
                for (name, urlStr, shaUrlStr) in files {
                    guard let url = URL(string: urlStr), let shaUrl = URL(string: shaUrlStr) else { continue }
                    let data = try Self.downloadBoundedData(from: url, maxBytes: 64 * 1024 * 1024)
                    guard data.count > 100_000 else {
                        throw NSError(domain: "rfor.geo", code: -1, userInfo: [NSLocalizedDescriptionKey: "\(name) download appears truncated"])
                    }
                    let shaData = try Self.downloadBoundedData(from: shaUrl, maxBytes: 4096)
                    let shaText = String(decoding: shaData, as: UTF8.self)
                    let expectedHex = shaText.split(whereSeparator: { $0.isWhitespace }).first.map { String($0).lowercased() } ?? ""
                    let actualHex = Self.sha256Hex(data)
                    guard expectedHex.count == 64, expectedHex == actualHex else {
                        throw NSError(domain: "rfor.geo", code: -5, userInfo: [NSLocalizedDescriptionKey: "\(name) SHA-256 verification failed"])
                    }
                    verified.append((name, data))
                }

                try fm.createDirectory(
                    at: parentRforDir,
                    withIntermediateDirectories: true,
                    attributes: [.posixPermissions: 0o700]
                )
                try? fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: parentRforDir.path)
                try fm.createDirectory(
                    at: destDir,
                    withIntermediateDirectories: true,
                    attributes: [.posixPermissions: 0o700]
                )
                try? fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: destDir.path)

                for (name, data) in verified {
                    try Self.writePrivateFileAtomically(data, to: destDir.appendingPathComponent(name))
                }
                DispatchQueue.main.async {
                    self.isUpdatingGeo = false
                    self.refreshGeoStatus()
                    self.showToast("Updated & verified geosite.dat & geoip.dat", isError: false)
                    self.hotReloadRunningExtension(fallbackOnError: false)
                }
            } catch {
                DispatchQueue.main.async {
                    self.isUpdatingGeo = false
                    self.refreshGeoStatus()
                    self.showToast("Geo update failed: \(error.localizedDescription)", isError: true)
                }
            }
        }
    }

    func hotReloadRunningExtension(fallbackOnError: Bool, savedDiskOverride: Bool? = nil) {
        let yaml = yamlText
        if let modeErr = validateRforAppNeModeConfig(yaml) {
            showToast(modeErr, isError: true)
            return
        }
        reloadRevision &+= 1
        let rev = reloadRevision
        NETransparentProxyManager.loadAllFromPreferences { [weak self] managers, loadError in
            guard let self = self else { return }
            if let loadError = loadError {
                DispatchQueue.main.async {
                    guard self.reloadRevision == rev else { return }
                    self.showToast("Failed to load proxy settings: \(loadError.localizedDescription)", isError: true)
                }
                return
            }
            guard let manager = managers?.first(where: {
                ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == guiExtensionBundleID
            }) else {
                DispatchQueue.main.async {
                    guard self.reloadRevision == rev else { return }
                    let _ = savedDiskOverride ?? self.saveConfigToDisk()
                    if fallbackOnError && self.isConnected {
                        self.startOrRestartProxy()
                    }
                }
                return
            }
            DispatchQueue.main.async {
                if self.reloadRevision == rev {
                    self.cachedManager = manager
                }
            }

            let persistPreferences: (@escaping (Bool) -> Void) -> Void = { done in
                DispatchQueue.main.async {
                    guard self.reloadRevision == rev else {
                        done(false)
                        return
                    }
                    let proto = (manager.protocolConfiguration as? NETunnelProviderProtocol) ?? NETunnelProviderProtocol()
                    proto.providerBundleIdentifier = guiExtensionBundleID
                    proto.serverAddress = "rfor"
                    proto.providerConfiguration = self.makeProviderConfig(yaml: yaml)
                    manager.protocolConfiguration = proto
                    manager.saveToPreferences { saveError in
                        if let saveError = saveError {
                            DispatchQueue.main.async {
                                if self.reloadRevision == rev {
                                    self.showToast("Failed to persist proxy preferences: \(saveError.localizedDescription)", isError: true)
                                }
                            }
                            done(false)
                        } else {
                            done(true)
                        }
                    }
                }
            }

            if manager.connection.status == .connected,
               let session = manager.connection as? NETunnelProviderSession,
               let payload = "RELOAD\n\(yaml)".data(using: .utf8) {
                do {
                    try session.sendProviderMessage(payload) { resp in
                        let text = resp.flatMap { String(data: $0, encoding: .utf8) } ?? ""
                        if text == "OK" {
                            DispatchQueue.main.async {
                                guard self.reloadRevision == rev else { return }
                                let savedDisk = savedDiskOverride ?? self.saveConfigToDisk()
                                persistPreferences { savedPrefs in
                                    DispatchQueue.main.async {
                                        if self.reloadRevision == rev && savedDisk && savedPrefs {
                                            self.appliedYamlSnapshot = yaml
                                        }
                                    }
                                }
                            }
                        } else {
                            DispatchQueue.main.async {
                                guard self.reloadRevision == rev else { return }
                                if fallbackOnError {
                                    self.startOrRestartProxy()
                                } else {
                                    self.showToast("Hot-reload failed: \(text)", isError: true)
                                }
                            }
                        }
                    }
                    return
                } catch {
                    NSLog("rfor GUI: RELOAD IPC failed: %@", error.localizedDescription)
                    DispatchQueue.main.async {
                        guard self.reloadRevision == rev else { return }
                        if !fallbackOnError {
                            self.showToast("Hot-reload IPC failed: \(error.localizedDescription)", isError: true)
                        }
                    }
                    if !fallbackOnError {
                        return
                    }
                }
            }

            DispatchQueue.main.async {
                guard self.reloadRevision == rev else { return }
                let savedDisk = savedDiskOverride ?? self.saveConfigToDisk()
                persistPreferences { savedPrefs in
                    DispatchQueue.main.async {
                        guard self.reloadRevision == rev else { return }
                        if savedDisk && savedPrefs && !self.isConnected {
                            self.appliedYamlSnapshot = yaml
                        }
                        if fallbackOnError && self.isConnected {
                            self.startOrRestartProxy()
                        }
                    }
                }
            }
        }
    }

    func startOrRestartProxy() {
        guard !isTransitioning else { return }
        let yaml = yamlText
        if let modeErr = validateRforAppNeModeConfig(yaml) {
            showToast(modeErr, isError: true)
            return
        }
        saveConfigToDisk()
        isTransitioning = true
        pendingStartYaml = yaml

        NETransparentProxyManager.loadAllFromPreferences { [weak self] managers, error in
            guard let self = self else { return }
            if let error = error {
                DispatchQueue.main.async {
                    self.isTransitioning = false
                    self.pendingStartYaml = nil
                    self.showToast("Failed to load proxy settings: \(error.localizedDescription)", isError: true)
                }
                return
            }
            let manager = managers?.first(where: {
                ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == guiExtensionBundleID
            }) ?? {
                let m = NETransparentProxyManager()
                m.localizedDescription = guiManagerDescription
                return m
            }()

            let proto = (manager.protocolConfiguration as? NETunnelProviderProtocol) ?? NETunnelProviderProtocol()
            proto.providerBundleIdentifier = guiExtensionBundleID
            proto.serverAddress = "rfor"
            proto.providerConfiguration = self.makeProviderConfig(yaml: yaml)
            manager.protocolConfiguration = proto
            manager.localizedDescription = guiManagerDescription
            manager.isEnabled = true

            manager.saveToPreferences { saveError in
                if let saveError = saveError {
                    DispatchQueue.main.async {
                        self.isTransitioning = false
                        self.pendingStartYaml = nil
                        self.showToast("Failed to save settings: \(saveError.localizedDescription)", isError: true)
                    }
                    return
                }
                manager.loadFromPreferences { reloadError in
                    if let reloadError = reloadError {
                        DispatchQueue.main.async {
                            self.isTransitioning = false
                            self.pendingStartYaml = nil
                            self.showToast("Failed to reload settings: \(reloadError.localizedDescription)", isError: true)
                        }
                        return
                    }
                    DispatchQueue.main.async {
                        self.cachedManager = manager
                        let beginStart: () -> Void = {
                            var startOptions: [String: NSObject] = [:]
                            if self.pendingClearTrafficOnStart {
                                startOptions["clear_traffic"] = NSNumber(value: true)
                            }
                            if self.pendingClearLogsOnStart {
                                startOptions["clear_logs"] = NSNumber(value: true)
                            }
                            do {
                                try manager.connection.startVPNTunnel(options: startOptions.isEmpty ? nil : startOptions)
                            } catch {
                                self.isTransitioning = false
                                self.pendingStartYaml = nil
                                self.showToast("Failed to start proxy: \(error.localizedDescription)", isError: true)
                            }
                        }

                        let cur = manager.connection.status
                        if cur == .connected || cur == .connecting || cur == .reasserting {
                            manager.connection.stopVPNTunnel()
                            let deadline = Date().addingTimeInterval(5)
                            Timer.scheduledTimer(withTimeInterval: 0.1, repeats: true) { timer in
                                let st = manager.connection.status
                                if st == .disconnected || st == .invalid {
                                    timer.invalidate()
                                    beginStart()
                                } else if Date() >= deadline {
                                    timer.invalidate()
                                    beginStart()
                                }
                            }
                        } else {
                            beginStart()
                        }
                    }
                }
            }
        }
    }

    func stopProxy() {
        guard !isTransitioning else { return }
        isTransitioning = true
        pendingStartYaml = nil
        NETransparentProxyManager.loadAllFromPreferences { [weak self] managers, _ in
            guard let self = self else { return }
            let mgr = managers?.first(where: {
                ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == guiExtensionBundleID
            })
            mgr?.connection.stopVPNTunnel()
            DispatchQueue.main.async {
                if let mgr = mgr { self.cachedManager = mgr }
                self.showToast("Transparent proxy stopped", isError: false)
                self.refreshStatus()
            }
        }
    }

    private func captureDisconnectFailureLogs() {
        DispatchQueue.global(qos: .utility).async { [weak self] in
            var captured: [String] = []
            let proc = Process()
            proc.executableURL = URL(fileURLWithPath: "/usr/bin/log")
            proc.arguments = [
                "show", "--last", "2m", "--style", "compact",
                "--predicate", "subsystem == \"yuguorui.RforApp.extension\""
            ]
            let pipe = Pipe()
            proc.standardOutput = pipe
            proc.standardError = Pipe()
            if (try? proc.run()) != nil {
                proc.waitUntilExit()
                if proc.terminationStatus == 0 {
                    let raw = String(data: pipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
                    let parsed = raw
                        .components(separatedBy: .newlines)
                        .filter { !$0.isEmpty && !$0.hasPrefix("Timestamp") }
                    if !parsed.isEmpty {
                        captured = Array(parsed.suffix(80))
                    }
                }
            }
            if captured.isEmpty {
                captured = ["[ERROR] Tunnel failed to connect. Verify YAML configuration and System Extension approval."]
            }
            DispatchQueue.main.async {
                guard let self = self, !self.isConnected else { return }
                self.lastDisconnectFailureLogs = captured
                self.refreshLogs()
            }
        }
    }

    private func applyConnectionStatus(_ st: NEVPNStatus?) {
        let prev = self.isConnected
        switch st {
        case .connected:
            self.isConnected = true
            self.isTransitioning = false
            self.extensionEnabled = true
            self.lastDisconnectFailureLogs = []
            if let startedYaml = self.pendingStartYaml {
                self.pendingStartYaml = nil
                self.appliedYamlSnapshot = startedYaml
                self.showToast("Transparent proxy started", isError: false)
            }
            self.refreshTraffic()
            self.refreshLogs()
        case .connecting, .disconnecting, .reasserting:
            self.isConnected = false
            self.isTransitioning = true
        default:
            self.isConnected = false
            self.isTransitioning = false
            if self.pendingStartYaml != nil {
                self.pendingStartYaml = nil
                self.showToast("Proxy failed to connect — check Logs (⌘L)", isError: true)
                self.refreshLogs()
                self.captureDisconnectFailureLogs()
            } else if prev {
                self.refreshLogs()
            }
        }
        if prev != self.isConnected {
            self.onStatusChange?(self.isConnected)
        }
    }

    func refreshStatus() {
        if isRefreshingStatus { return }
        isRefreshingStatus = true
        NETransparentProxyManager.loadAllFromPreferences { [weak self] managers, _ in
            guard let self = self else { return }
            let mgr = managers?.first(where: {
                ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == guiExtensionBundleID
            })
            let st = mgr?.connection.status
            DispatchQueue.main.async {
                self.isRefreshingStatus = false
                self.cachedManager = mgr
                self.applyConnectionStatus(st)
            }
        }
    }

    func refreshLogs() {
        let applyDisconnectedState: () -> Void = { [weak self] in
            DispatchQueue.global(qos: .userInitiated).async { [weak self] in
                guard let self = self else { return }
                let fileLines = readUserPrivateLogTailLines(maxLines: 300)
                DispatchQueue.main.async {
                    guard !self.isConnected else { return }
                    let resolved: [String]
                    if self.pendingClearLogsOnStart && fileLines.isEmpty {
                        resolved = []
                    } else if !fileLines.isEmpty {
                        resolved = fileLines
                    } else {
                        resolved = self.lastDisconnectFailureLogs
                    }
                    if self.logLines != resolved {
                        self.logLines = resolved
                    }
                }
            }
        }

        let fetchFromSession: (NETunnelProviderSession) -> Void = { [weak self] session in
            guard let self = self else { return }
            // Flush any disconnected-state Clear Logs before reading LOGS so old
            // persisted log lines never reappear upon reconnecting.
            if self.pendingClearLogsOnStart {
                if let clearPayload = "CLEAR_LOGS".data(using: .utf8) {
                    do {
                        try session.sendProviderMessage(clearPayload) { [weak self] resp in
                            guard let self = self else { return }
                            let ack = resp.flatMap { String(data: $0, encoding: .utf8) } ?? ""
                            if ack == "OK" {
                                DispatchQueue.main.async {
                                    self.pendingClearLogsOnStart = false
                                    self.refreshLogs()
                                }
                            }
                        }
                    } catch {
                        NSLog("rfor GUI: CLEAR_LOGS IPC failed: %@", error.localizedDescription)
                    }
                }
                return
            }
            guard let payload = "LOGS".data(using: .utf8) else { return }
            do {
                try session.sendProviderMessage(payload) { [weak self] resp in
                    guard let self = self else { return }
                    guard let data = resp else {
                        NSLog("rfor GUI: LOGS IPC returned nil; falling back to disk log file")
                        applyDisconnectedState()
                        return
                    }
                    let content = String(decoding: data, as: UTF8.self)
                    let lines = content.components(separatedBy: .newlines).filter { !$0.isEmpty }
                    let tail = lines.count > 300 ? Array(lines.suffix(300)) : lines
                    DispatchQueue.main.async {
                        guard !self.pendingClearLogsOnStart else { return }
                        if tail != self.logLines { self.logLines = tail }
                    }
                }
            } catch {
                NSLog("rfor GUI: LOGS IPC failed: %@; falling back to disk log file", error.localizedDescription)
                applyDisconnectedState()
            }
        }

        if let mgr = cachedManager {
            if mgr.connection.status == .connected,
               let session = mgr.connection as? NETunnelProviderSession {
                fetchFromSession(session)
            } else {
                applyDisconnectedState()
            }
            return
        }

        NETransparentProxyManager.loadAllFromPreferences { [weak self] managers, _ in
            guard let self = self else { return }
            guard let mgr = managers?.first(where: {
                ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == guiExtensionBundleID
            }) else {
                applyDisconnectedState()
                return
            }
            DispatchQueue.main.async { self.cachedManager = mgr }
            if mgr.connection.status == .connected,
               let session = mgr.connection as? NETunnelProviderSession {
                fetchFromSession(session)
            } else {
                applyDisconnectedState()
            }
        }
    }

    func filteredLogLines() -> [String] {
        let q = logSearch.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return logLines.filter { line in
            switch logFilter {
            case .all: break
            case .proxy: if !line.contains("Outbound(PROXY)") { return false }
            case .appBypass: if !line.contains("bypass by app filter") { return false }
            case .drop: if !line.contains("Outbound(DROP)") && !line.contains("NXDOMAIN") { return false }
            case .error: if !line.contains("ERROR") && !line.contains("WARN") { return false }
            }
            return q.isEmpty || line.lowercased().contains(q)
        }
    }

    func clearLogs() {
        clearUserPrivateLogFiles()
        logLines = []
        lastDisconnectFailureLogs = []
        pendingClearLogsOnStart = true
        showToast("Logs cleared", isError: false)

        let sendClear: (NETunnelProviderSession) -> Void = { [weak self] session in
            guard let payload = "CLEAR_LOGS".data(using: .utf8) else { return }
            do {
                try session.sendProviderMessage(payload) { [weak self] resp in
                    let ack = resp.flatMap { String(data: $0, encoding: .utf8) } ?? ""
                    DispatchQueue.main.async {
                        if ack == "OK" {
                            self?.pendingClearLogsOnStart = false
                        } else {
                            self?.showToast("Failed to clear extension logs", isError: true)
                        }
                    }
                }
            } catch {
                DispatchQueue.main.async {
                    self?.showToast("Clear logs IPC failed: \(error.localizedDescription)", isError: true)
                }
            }
        }
        if let mgr = cachedManager {
            if mgr.connection.status == .connected,
               let session = mgr.connection as? NETunnelProviderSession {
                sendClear(session)
            }
            return
        }
        NETransparentProxyManager.loadAllFromPreferences { [weak self] managers, _ in
            if let mgr = managers?.first(where: {
                ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == guiExtensionBundleID
            }) {
                DispatchQueue.main.async { self?.cachedManager = mgr }
                if mgr.connection.status == .connected,
                   let session = mgr.connection as? NETunnelProviderSession {
                    sendClear(session)
                }
            }
        }
    }
}

// MARK: - Custom Refined Controls (Compact macOS Native Craft)

struct ScopeSegmentedControl: View {
    @Binding var selection: TrafficFilterScope
    @Environment(\.colorScheme) private var colorScheme

    var body: some View {
        let p = RforPalette(isDark: colorScheme == .dark)
        HStack(spacing: 1.5) {
            ForEach(TrafficFilterScope.allCases) { item in
                let active = selection == item
                Button {
                    withAnimation(.easeOut(duration: 0.14)) {
                        selection = item
                    }
                } label: {
                    Text(item.rawValue)
                        .font(.system(size: 11, weight: active ? .semibold : .medium))
                        .foregroundColor(active ? p.textPrimary : p.textSecondary)
                        .padding(.horizontal, 8)
                        .frame(height: 20)
                        .background(
                            Group {
                                if active {
                                    RoundedRectangle(cornerRadius: 5, style: .continuous)
                                        .fill(p.isDark ? Color.white.opacity(0.14) : Color.white)
                                        .overlay(
                                            RoundedRectangle(cornerRadius: 5, style: .continuous)
                                                .stroke(p.isDark ? Color.white.opacity(0.10) : Color.black.opacity(0.08), lineWidth: 0.5)
                                        )
                                        .shadow(color: .black.opacity(p.isDark ? 0.24 : 0.06), radius: 1.5, y: 0.8)
                                }
                            }
                        )
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
            }
        }
        .padding(2)
        .background(
            RoundedRectangle(cornerRadius: 6.5, style: .continuous)
                .fill(p.isDark ? Color.black.opacity(0.28) : Color.black.opacity(0.055))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 6.5, style: .continuous)
                .stroke(p.hairline, lineWidth: 0.5)
        )
    }
}

struct ProxyMasterSwitch: View {
    let isOn: Bool
    let isTransitioning: Bool
    let onToggle: (Bool) -> Void
    @Environment(\.colorScheme) private var colorScheme

    var body: some View {
        let p = RforPalette(isDark: colorScheme == .dark)
        Button {
            guard !isTransitioning else { return }
            onToggle(!isOn)
        } label: {
            ZStack(alignment: isOn ? .trailing : .leading) {
                Capsule()
                    .fill(
                        isTransitioning
                            ? p.orangeDot.opacity(0.85)
                            : (isOn ? p.greenDot : (p.isDark ? Color.white.opacity(0.16) : Color.black.opacity(0.14)))
                    )
                    .frame(width: 32, height: 18)
                    .overlay(
                        Capsule()
                            .stroke(Color.black.opacity(p.isDark ? 0.25 : 0.08), lineWidth: 0.5)
                    )
                Circle()
                    .fill(Color.white)
                    .frame(width: 14, height: 14)
                    .shadow(color: .black.opacity(0.20), radius: 1.5, y: 0.8)
                    .padding(2)
            }
            .animation(.spring(response: 0.22, dampingFraction: 0.78), value: isOn)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .disabled(isTransitioning)
        .help(isOn ? "Stop Transparent Proxy (⌘T)" : "Start Transparent Proxy (⌘T)")
    }
}

struct StatusPill: View {
    let label: String
    let dotColor: Color
    let textColor: Color
    let filledDot: Bool
    let subtle: Bool
    @Environment(\.colorScheme) private var colorScheme

    var body: some View {
        let isDark = colorScheme == .dark
        HStack(spacing: 4.5) {
            Circle()
                .fill(filledDot ? dotColor : Color.clear)
                .overlay(Circle().stroke(dotColor, lineWidth: 1.3))
                .frame(width: 5.5, height: 5.5)
            Text(label)
                .font(.system(size: 10.5, weight: subtle ? .regular : .medium))
                .foregroundColor(textColor)
        }
        .padding(.horizontal, subtle ? 4 : 7)
        .padding(.vertical, 2.5)
        .background(
            Group {
                if !subtle {
                    Capsule()
                        .fill(dotColor.opacity(isDark ? 0.15 : 0.10))
                }
            }
        )
        .overlay(
            Group {
                if !subtle {
                    Capsule()
                        .stroke(dotColor.opacity(isDark ? 0.28 : 0.20), lineWidth: 0.5)
                }
            }
        )
    }
}

struct AppPolicyToggleSwitch: View {
    let isOn: Bool
    let onToggle: (Bool) -> Void
    @Environment(\.colorScheme) private var colorScheme

    var body: some View {
        let p = RforPalette(isDark: colorScheme == .dark)
        Button {
            withAnimation(.spring(response: 0.20, dampingFraction: 0.82)) {
                onToggle(!isOn)
            }
        } label: {
            ZStack(alignment: isOn ? .trailing : .leading) {
                Capsule()
                    .fill(isOn ? p.greenDot : p.redSwitch)
                    .frame(width: 30, height: 17)
                    .overlay(
                        Capsule()
                            .stroke(Color.black.opacity(p.isDark ? 0.25 : 0.08), lineWidth: 0.5)
                    )
                Circle()
                    .fill(Color.white)
                    .frame(width: 13, height: 13)
                    .shadow(color: .black.opacity(0.20), radius: 1.4, y: 0.7)
                    .padding(2)
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .help(isOn ? "Managed by rfor — click to bypass" : "Bypassed — click to manage with rfor")
    }
}

struct CompactToggleSwitch: View {
    @Binding var isOn: Bool
    let tint: Color
    @Environment(\.colorScheme) private var colorScheme

    var body: some View {
        let isDark = colorScheme == .dark
        Button {
            withAnimation(.spring(response: 0.20, dampingFraction: 0.80)) {
                isOn.toggle()
            }
        } label: {
            ZStack(alignment: isOn ? .trailing : .leading) {
                Capsule()
                    .fill(isOn ? tint : (isDark ? Color.white.opacity(0.16) : Color.black.opacity(0.14)))
                    .frame(width: 32, height: 18)
                    .overlay(Capsule().stroke(Color.black.opacity(isDark ? 0.25 : 0.07), lineWidth: 0.5))
                Circle()
                    .fill(Color.white)
                    .frame(width: 14, height: 14)
                    .shadow(color: .black.opacity(0.18), radius: 1.5, y: 0.8)
                    .padding(2)
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }
}

// MARK: - Interactive Recent Connection Row (Click to Cycle / Menu to Pick Rule)

private struct RecentFlowRowView: View {
    let flow: RecentFlowEntryDTO
    let displayAction: String
    let isCustomRule: Bool
    let outboundNames: [String]
    let hasRemovableRule: Bool
    let onCycle: () -> Void
    let onSelectTarget: (_ host: String, _ useSuffix: Bool, _ target: String) -> Void
    let onRemoveRule: (_ host: String) -> Void

    @State private var isHovered = false
    @Environment(\.colorScheme) private var colorScheme

    private func shortLabel(_ action: String) -> String {
        switch action {
        case "BYPASS_APP": return "BYPASS"
        case "BYPASS_CIDR": return "CIDR"
        case "BYPASS_PORT": return "PORT"
        default: return action
        }
    }

    private func badgeColor(_ action: String, p: RforPalette) -> Color {
        switch action {
        case "PROXY": return p.green
        case "DROP": return p.pink
        case "BYPASS_APP", "BYPASS_CIDR", "BYPASS_PORT": return p.orange
        case "DIRECT": return p.textSecondary
        default: return p.blue
        }
    }

    @ViewBuilder
    private func routeMenuItems(host: String, suffix: String?, isIp: Bool) -> some View {
        let labelHost = isIp ? host : host
        Section(isIp ? "IP Rule (\(labelHost))" : "Exact Domain (\(labelHost))") {
            ForEach(outboundNames, id: \.self) { ob in
                Button {
                    onSelectTarget(host, false, ob)
                } label: {
                    HStack {
                        Text("\(labelHost) → \(ob)")
                        if displayAction == ob {
                            Image(systemName: "checkmark")
                        }
                    }
                }
            }
        }
        if !isIp {
            let suffixTarget = suffix ?? host
            Section("Domain Suffix (*.\(suffixTarget))") {
                ForEach(outboundNames, id: \.self) { ob in
                    Button {
                        onSelectTarget(suffixTarget, true, ob)
                    } label: {
                        Text("*.\(suffixTarget) → \(ob)")
                    }
                }
            }
        }
        if hasRemovableRule {
            Divider()
            Button(role: .destructive) {
                onRemoveRule(host)
            } label: {
                Text("Remove Custom Rule")
            }
        }
    }

    var body: some View {
        let p = RforPalette(isDark: colorScheme == .dark)
        let host = RforGuiModel.extractHost(from: flow.target)
        let ip = RforGuiModel.ipInfo(for: host)
        let suffix = RforGuiModel.suggestedSuffix(for: host)
        let actionColor = badgeColor(displayAction, p: p)
        let canRoute = !host.isEmpty && !displayAction.hasPrefix("BYPASS_")

        HStack(spacing: 6) {
            // Left + middle clickable area: single click cycles route target immediately
            Button {
                if canRoute {
                    onCycle()
                }
            } label: {
                HStack(spacing: 6) {
                    Text(flow.protocolName)
                        .font(.system(size: 9, weight: .semibold, design: .monospaced))
                        .foregroundColor(p.textTertiary)
                        .frame(width: 24, alignment: .leading)
                    Text(flow.target)
                        .font(.system(size: 10.5, design: .monospaced))
                        .foregroundColor(p.textPrimary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                    if flow.count > 1 {
                        Text("×\(flow.count)")
                            .font(.system(size: 9.5, weight: .medium, design: .monospaced).monospacedDigit())
                            .foregroundColor(p.textTertiary)
                            .fixedSize()
                    }
                    Spacer(minLength: 4)
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .help(canRoute ? "Click to switch route target (\(outboundNames.joined(separator: " → ")))" : "Bypassed by app/CIDR/port filter")

            if canRoute {
                Menu {
                    routeMenuItems(host: host, suffix: suffix, isIp: ip.isIp)
                } label: {
                    (
                        Text(shortLabel(displayAction))
                            .font(.system(size: 9, weight: .semibold))
                            .foregroundColor(actionColor)
                        + Text(" ")
                        + Text(Image(systemName: "chevron.down"))
                            .font(.system(size: 7, weight: .semibold))
                            .foregroundColor(actionColor.opacity(0.75))
                    )
                    .padding(.horizontal, 5.5)
                    .padding(.vertical, 2)
                    .background(
                        RoundedRectangle(cornerRadius: 4, style: .continuous)
                            .fill(actionColor.opacity(p.isDark ? 0.18 : 0.11))
                    )
                    .overlay(
                        RoundedRectangle(cornerRadius: 4, style: .continuous)
                            .stroke(isCustomRule ? actionColor.opacity(0.45) : Color.clear, lineWidth: 0.6)
                    )
                }
                .menuStyle(.borderlessButton)
                .menuIndicator(.hidden)
                .fixedSize()
                .help("Pick route target or suffix rule for \(host)")
            } else {
                Text(shortLabel(displayAction))
                    .font(.system(size: 9, weight: .semibold))
                    .foregroundColor(actionColor)
                    .padding(.horizontal, 5)
                    .padding(.vertical, 1.5)
                    .background(
                        RoundedRectangle(cornerRadius: 3.5, style: .continuous)
                            .fill(actionColor.opacity(p.isDark ? 0.16 : 0.10))
                    )
            }
        }
        .padding(.horizontal, 8)
        .padding(.vertical, 5)
        .background(isHovered && canRoute ? p.rowHover : Color.clear)
        .onHover { isHovered = $0 }
        .contextMenu {
            if canRoute {
                routeMenuItems(host: host, suffix: suffix, isIp: ip.isIp)
            }
        }
    }
}

// MARK: - Compact App Row with Inline Expandable Inspector

struct AppRowView: View {
    let item: UnifiedAppRowItem
    let bundleIcon: NSImage?
    let status: (label: String, dot: Color, text: Color, filled: Bool, subtle: Bool)
    let allowed: Bool
    let isExpanded: Bool
    let compactBytes: String?
    let fullBytes: String?
    let flows: [RecentFlowEntryDTO]
    let outboundNames: [String]
    let effectiveActionForFlow: (RecentFlowEntryDTO) -> (label: String, isCustomRule: Bool)
    let hasRuleForHost: (String) -> Bool
    let onSelect: () -> Void
    let onToggleProxy: (Bool) -> Void
    let onCopyIdentifier: () -> Void
    let onCycleFlowTarget: (RecentFlowEntryDTO) -> Void
    let onSelectFlowTarget: (_ host: String, _ useSuffix: Bool, _ target: String) -> Void
    let onRemoveFlowRule: (_ host: String) -> Void

    @State private var isHovered = false
    @Environment(\.colorScheme) private var colorScheme

    private func flowShortAction(_ action: String) -> String {
        switch action {
        case "PROXY": return "PROXY"
        case "DIRECT": return "DIRECT"
        case "DROP": return "DROP"
        case "BYPASS_APP": return "BYPASS"
        case "BYPASS_CIDR": return "CIDR"
        case "BYPASS_PORT": return "PORT"
        default: return action
        }
    }

    private func flowActionColor(_ action: String, p: RforPalette) -> Color {
        switch action {
        case "PROXY": return p.green
        case "DROP": return p.pink
        case "BYPASS_APP": return p.orange
        default: return p.textSecondary
        }
    }

    var body: some View {
        let p = RforPalette(isDark: colorScheme == .dark)
        let title = formattedAppTitle(for: item)
        let kindTag = appKindTag(for: item)

        VStack(spacing: 0) {
            // Main compact row (~44px)
            HStack(spacing: 10) {
                AppIconBadge(item: item, bundleIcon: bundleIcon, size: 26)

                VStack(alignment: .leading, spacing: 1.5) {
                    Text(title)
                        .font(.system(size: 12.5, weight: .medium))
                        .foregroundColor(p.textPrimary)
                        .lineLimit(1)

                    if let live = item.live {
                        HStack(spacing: 4) {
                            Text(live.last_target)
                                .font(.system(size: 10.5, design: .monospaced))
                                .foregroundColor(p.textSecondary)
                                .lineLimit(1)
                                .truncationMode(.middle)
                            if let compactBytes = compactBytes {
                                Text("·")
                                    .font(.system(size: 10))
                                    .foregroundColor(p.textTertiary)
                                Text(compactBytes)
                                    .font(.system(size: 10).monospacedDigit())
                                    .foregroundColor(p.textTertiary)
                                    .fixedSize()
                            }
                        }
                    } else {
                        Text("No traffic yet")
                            .font(.system(size: 10.5))
                            .foregroundColor(p.textTertiary)
                            .lineLimit(1)
                    }
                }

                Spacer(minLength: 6)

                AppPolicyToggleSwitch(isOn: allowed) { newValue in
                    onToggleProxy(newValue)
                }
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 7)
            .contentShape(Rectangle())
            .onTapGesture(perform: onSelect)

            // Inline progressive-disclosure detail drawer (no wide side panel needed)
            if isExpanded {
                VStack(alignment: .leading, spacing: 8) {
                    Rectangle()
                        .fill(p.hairline)
                        .frame(height: 0.5)

                    // Metadata & copyable identifier
                    HStack(spacing: 6) {
                        Text(item.identifier)
                            .font(.system(size: 10.5, design: .monospaced))
                            .foregroundColor(p.textSecondary)
                            .lineLimit(1)
                            .truncationMode(.middle)
                            .textSelection(.enabled)

                        Button(action: onCopyIdentifier) {
                            Image(systemName: "doc.on.doc")
                                .font(.system(size: 9.5))
                                .foregroundColor(p.textTertiary)
                        }
                        .buttonStyle(.plain)
                        .help("Copy identifier")

                        if let tag = kindTag {
                            Text(tag)
                                .font(.system(size: 9, weight: .medium))
                                .foregroundColor(p.textTertiary)
                                .padding(.horizontal, 4.5)
                                .padding(.vertical, 1)
                                .background(RoundedRectangle(cornerRadius: 3).fill(p.inputBg))
                        }

                        Spacer(minLength: 4)

                        if let fullBytes = fullBytes {
                            Text(fullBytes)
                                .font(.system(size: 10).monospacedDigit())
                                .foregroundColor(p.textTertiary)
                        }
                    }

                    // Compact 4-column inline stat strip
                    if let live = item.live {
                        HStack(spacing: 5) {
                            miniStat("PROXY", "\(live.proxied_flows)", p.green, p: p)
                            miniStat("DIRECT", "\(live.direct_flows)", p.textSecondary, p: p)
                            miniStat("DROP", "\(live.dropped_flows)", p.pink, p: p)
                            miniStat("BYPASS", "\(live.bypassed_flows)", p.orange, p: p)
                        }
                    }

                    // Recent connections (up to 200 per app, scrollable when > 6 rows)
                    if !flows.isEmpty {
                        let visibleFlows = Array(flows.prefix(200))
                        VStack(alignment: .leading, spacing: 4) {
                            HStack {
                                Text("Recent connections")
                                    .font(.system(size: 9.5, weight: .semibold))
                                    .foregroundColor(p.textTertiary)
                                Spacer(minLength: 4)
                                Text("\(visibleFlows.count) / 200")
                                    .font(.system(size: 9.5, weight: .medium, design: .monospaced))
                                    .foregroundColor(p.textTertiary)
                            }
                            .padding(.horizontal, 2)

                            Group {
                                if visibleFlows.count > 6 {
                                    ScrollView(.vertical, showsIndicators: true) {
                                        LazyVStack(spacing: 0) {
                                            ForEach(Array(visibleFlows.enumerated()), id: \.element.id) { idx, f in
                                                let eff = effectiveActionForFlow(f)
                                                RecentFlowRowView(
                                                    flow: f,
                                                    displayAction: eff.label,
                                                    isCustomRule: eff.isCustomRule,
                                                    outboundNames: outboundNames,
                                                    hasRemovableRule: hasRuleForHost(f.target),
                                                    onCycle: { onCycleFlowTarget(f) },
                                                    onSelectTarget: onSelectFlowTarget,
                                                    onRemoveRule: onRemoveFlowRule
                                                )

                                                if idx < visibleFlows.count - 1 {
                                                    Rectangle()
                                                        .fill(p.hairline)
                                                        .frame(height: 0.5)
                                                        .padding(.leading, 8)
                                                }
                                            }
                                        }
                                    }
                                    .frame(height: 192)
                                } else {
                                    VStack(spacing: 0) {
                                        ForEach(Array(visibleFlows.enumerated()), id: \.element.id) { idx, f in
                                            let eff = effectiveActionForFlow(f)
                                            RecentFlowRowView(
                                                flow: f,
                                                displayAction: eff.label,
                                                isCustomRule: eff.isCustomRule,
                                                outboundNames: outboundNames,
                                                hasRemovableRule: hasRuleForHost(f.target),
                                                onCycle: { onCycleFlowTarget(f) },
                                                onSelectTarget: onSelectFlowTarget,
                                                onRemoveRule: onRemoveFlowRule
                                            )

                                            if idx < visibleFlows.count - 1 {
                                                Rectangle()
                                                    .fill(p.hairline)
                                                    .frame(height: 0.5)
                                                    .padding(.leading, 8)
                                            }
                                        }
                                    }
                                }
                            }
                            .background(RoundedRectangle(cornerRadius: 6, style: .continuous).fill(p.card))
                            .overlay(RoundedRectangle(cornerRadius: 6, style: .continuous).stroke(p.hairline, lineWidth: 0.5))
                        }
                    } else {
                        Text("No connections recorded yet")
                            .font(.system(size: 10.5))
                            .foregroundColor(p.textTertiary)
                    }
                }
                .padding(.horizontal, 10)
                .padding(.bottom, 10)
                .transition(.opacity.combined(with: .move(edge: .top)))
            }
        }
        .background(
            RoundedRectangle(cornerRadius: 8, style: .continuous)
                .fill(isExpanded ? p.chrome : (isHovered ? p.rowHover : Color.clear))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 8, style: .continuous)
                .stroke(isExpanded ? p.strongHairline : Color.clear, lineWidth: 0.5)
        )
        .padding(.horizontal, 6)
        .padding(.vertical, isExpanded ? 3 : 0)
        .onHover { isHovered = $0 }
    }

    private func miniStat(_ label: String, _ value: String, _ color: Color, p: RforPalette) -> some View {
        HStack(spacing: 4) {
            Text(value)
                .font(.system(size: 11, weight: .semibold).monospacedDigit())
                .foregroundColor(color)
            Text(label)
                .font(.system(size: 9.5, weight: .medium))
                .foregroundColor(p.textTertiary)
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 4.5)
        .background(RoundedRectangle(cornerRadius: 5, style: .continuous).fill(p.card))
        .overlay(RoundedRectangle(cornerRadius: 5, style: .continuous).stroke(p.hairline, lineWidth: 0.5))
    }
}

// MARK: - Compact Single-Screen macOS Utility Root View (440x480 Default)

struct RforGuiRootView: View {
    @ObservedObject var model: RforGuiModel
    @FocusState private var searchFocused: Bool
    @State private var showSearchBar = false
    @State private var isDropTargeted = false
    @State private var modeMenuHovered = false
    @Environment(\.colorScheme) private var colorScheme

    private static func formatBytes(_ bytes: UInt64) -> String {
        if bytes < 1024 { return "\(bytes) B" }
        let kb = Double(bytes) / 1024.0
        if kb < 1024.0 { return String(format: "%.0f KB", kb) }
        let mb = kb / 1024.0
        if mb < 1024.0 { return String(format: "%.1f MB", mb) }
        return String(format: "%.2f GB", mb / 1024.0)
    }

    private static func formatBytesDetailed(_ bytes: UInt64) -> String {
        if bytes < 1024 { return "\(bytes) B" }
        let kb = Double(bytes) / 1024.0
        if kb < 1024.0 { return String(format: "%.1f KB", kb) }
        let mb = kb / 1024.0
        if mb < 1024.0 { return String(format: "%.1f MB", mb) }
        return String(format: "%.2f GB", mb / 1024.0)
    }

    var body: some View {
        let p = RforPalette(isDark: colorScheme == .dark)
        let allItems = model.allUnifiedApps()
        let filteredItems = model.filteredUnifiedApps()
        let hasContent = !allItems.isEmpty

        ZStack(alignment: .bottom) {
            VStack(spacing: 0) {
                topBar(hasContent: hasContent, p: p)

                Rectangle()
                    .fill(p.hairline)
                    .frame(height: 0.5)

                if model.needsApplicationsInstall {
                    applicationsInstallBanner(p: p)
                    Rectangle()
                        .fill(p.hairline)
                        .frame(height: 0.5)
                } else if !model.extensionEnabled {
                    extensionActivationBanner(p: p)
                    Rectangle()
                        .fill(p.hairline)
                        .frame(height: 0.5)
                }

                // Progressive-disclosure compact filter/search sub-bar
                if hasContent {
                    filterSubBar(allItems: allItems, p: p)
                    Rectangle()
                        .fill(p.hairline)
                        .frame(height: 0.5)
                }

                mainContent(allItems: allItems, filteredItems: filteredItems, p: p)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
            .background(p.canvas)
            .ignoresSafeArea(.container, edges: .top)

            // Native Finder drop-zone feedback
            if isDropTargeted {
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .strokeBorder(p.blue, style: StrokeStyle(lineWidth: 2, dash: [6, 4]))
                    .background(RoundedRectangle(cornerRadius: 10).fill(p.blue.opacity(0.08)))
                    .padding(10)
                    .overlay(
                        VStack(spacing: 6) {
                            Image(systemName: "arrow.down.app.fill")
                                .font(.system(size: 24))
                                .foregroundColor(p.blue)
                            Text(model.appMode == .allowlistMode ? "Drop to add to proxy" : "Drop to bypass proxy")
                                .font(.system(size: 13, weight: .semibold))
                                .foregroundColor(p.textPrimary)
                        }
                    )
                    .allowsHitTesting(false)
            }

            // Floating vibrancy toast
            if let toast = model.toastText {
                HStack(spacing: 6) {
                    Image(systemName: model.toastIsError ? "exclamationmark.circle.fill" : "checkmark.circle.fill")
                        .font(.system(size: 12))
                        .foregroundColor(model.toastIsError ? p.pink : p.greenDot)
                    Text(toast)
                        .font(.system(size: 11.5, weight: .medium))
                        .foregroundColor(p.textPrimary)
                        .lineLimit(1)
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 7)
                .background(
                    Capsule()
                        .fill(.ultraThinMaterial)
                        .shadow(color: .black.opacity(p.isDark ? 0.36 : 0.14), radius: 12, y: 4)
                )
                .overlay(Capsule().stroke(p.strongHairline, lineWidth: 0.5))
                .padding(.bottom, 14)
                .transition(.move(edge: .bottom).combined(with: .opacity))
            }
        }
        .frame(minWidth: 390, minHeight: 360)
        .onDrop(of: [.fileURL], isTargeted: $isDropTargeted) { providers in
            var urls: [URL] = []
            let group = DispatchGroup()
            for p in providers {
                group.enter()
                _ = p.loadObject(ofClass: URL.self) { url, _ in
                    if let url = url { urls.append(url) }
                    group.leave()
                }
            }
            group.notify(queue: .main) {
                if !urls.isEmpty { _ = model.handleDroppedFileURLs(urls) }
            }
            return true
        }
        .sheet(isPresented: $model.showAddAppSheet) {
            AddAppSheetView(model: model)
        }
        .sheet(isPresented: $model.showRulesSheet) {
            RulesSheetView(model: model)
        }
        .sheet(isPresented: $model.showSettingsSheet) {
            SettingsSheetView(model: model)
        }
        .sheet(isPresented: $model.showLogsSheet) {
            LogsSheetView(model: model)
        }
        .background(
            Group {
                Button("") {
                    withAnimation(.easeOut(duration: 0.15)) {
                        showSearchBar = true
                    }
                    searchFocused = true
                }.keyboardShortcut("f", modifiers: .command)
                Button("") {
                    guard !model.isTransitioning else { return }
                    if model.isConnected { model.stopProxy() } else { model.startOrRestartProxy() }
                }.keyboardShortcut("t", modifiers: .command)
                Button("") { model.showAddAppSheet = true }.keyboardShortcut("n", modifiers: .command)
                Button("") { model.showRulesSheet = true }.keyboardShortcut("r", modifiers: .command)
                Button("") { model.showSettingsSheet = true }.keyboardShortcut(",", modifiers: .command)
                Button("") {
                    model.refreshLogs()
                    model.showLogsSheet = true
                }.keyboardShortcut("l", modifiers: .command)
                Button("") { model.clearTrafficStats() }.keyboardShortcut("k", modifiers: .command)
                Button("") {
                    if showSearchBar || !model.searchQuery.isEmpty {
                        withAnimation(.easeOut(duration: 0.15)) {
                            model.searchQuery = ""
                            showSearchBar = false
                        }
                    } else if model.selectedAppId != nil {
                        withAnimation(.easeOut(duration: 0.16)) {
                            model.selectedAppId = nil
                        }
                    }
                }.keyboardShortcut(.escape, modifiers: [])
            }
            .opacity(0)
            .frame(width: 0, height: 0)
        )
    }

    // MARK: - Ultra-Sparse 46px Unified Titlebar

    private func topBar(hasContent: Bool, p: RforPalette) -> some View {
        let searchActive = showSearchBar || !model.searchQuery.isEmpty

        return HStack(spacing: 8) {
            // Room for unified macOS traffic lights integrated flush-left
            Spacer().frame(width: 72)

            // Mascot + Mode Dropdown
            HStack(spacing: 6) {
                AppMascotView(size: 20)

                Menu {
                    ForEach(AppFilterMode.allCases) { m in
                        Button {
                            model.switchAppMode(m)
                        } label: {
                            HStack {
                                Text(m.rawValue)
                                if model.appMode == m { Image(systemName: "checkmark") }
                            }
                        }
                    }
                } label: {
                    (
                        Text(model.appMode == .allowlistMode ? "Allowlist" : "All Apps")
                            .font(.system(size: 12.5, weight: .semibold))
                            .foregroundColor(p.textPrimary)
                        + Text(" ")
                        + Text(Image(systemName: "chevron.down"))
                            .font(.system(size: 9, weight: .semibold))
                            .foregroundColor(p.textSecondary)
                    )
                    .padding(.horizontal, 6)
                    .padding(.vertical, 3.5)
                    .background(
                        RoundedRectangle(cornerRadius: 6, style: .continuous)
                            .fill(modeMenuHovered ? p.rowHover : Color.clear)
                    )
                }
                .menuStyle(.borderlessButton)
                .menuIndicator(.hidden)
                .fixedSize()
                .onHover { modeMenuHovered = $0 }
                .help("Switch App Routing Mode")
            }

            Spacer(minLength: 12)

            // Sparse right actions
            HStack(spacing: 2) {
                if hasContent {
                    ToolbarIconButton(
                        symbol: "magnifyingglass",
                        help: "Search Apps (⌘F)",
                        active: searchActive
                    ) {
                        withAnimation(.easeOut(duration: 0.15)) {
                            if searchActive {
                                model.searchQuery = ""
                                showSearchBar = false
                            } else {
                                showSearchBar = true
                                searchFocused = true
                            }
                        }
                    }
                }
                ToolbarIconButton(symbol: "plus", help: "Add App Rule (⌘N)") {
                    model.showAddAppSheet = true
                }
                ToolbarIconButton(symbol: "arrow.triangle.branch", help: "Routing Rules (⌘R)") {
                    model.showRulesSheet = true
                }
                ToolbarIconButton(symbol: "gearshape", help: "Settings (⌘,)") {
                    model.showSettingsSheet = true
                }
            }

            Rectangle()
                .fill(p.hairline)
                .frame(width: 0.5, height: 16)

            ProxyMasterSwitch(
                isOn: model.isConnected,
                isTransitioning: model.isTransitioning
            ) { on in
                if on { model.startOrRestartProxy() } else { model.stopProxy() }
            }
        }
        .padding(.trailing, 12)
        .frame(height: 46)
        .background(p.chrome)
    }

    // MARK: - Slim 34px Progressive Filter / Inline Search Bar

    private func filterSubBar(allItems: [UnifiedAppRowItem], p: RforPalette) -> some View {
        let searchActive = showSearchBar || !model.searchQuery.isEmpty
        let managedCount = allItems.filter { model.isItemManaged($0) }.count

        return HStack(spacing: 8) {
            if searchActive {
                HStack(spacing: 6) {
                    Image(systemName: "magnifyingglass")
                        .font(.system(size: 11))
                        .foregroundColor(p.blue)
                    TextField("Search apps or domains…", text: $model.searchQuery)
                        .textFieldStyle(.plain)
                        .font(.system(size: 11.5))
                        .foregroundColor(p.textPrimary)
                        .focused($searchFocused)
                    Button {
                        withAnimation(.easeOut(duration: 0.15)) {
                            model.searchQuery = ""
                            showSearchBar = false
                        }
                    } label: {
                        Image(systemName: "xmark.circle.fill")
                            .font(.system(size: 11.5))
                            .foregroundColor(p.textTertiary)
                    }
                    .buttonStyle(.plain)
                    .help("Close search (Esc)")
                }
                .padding(.horizontal, 8)
                .frame(height: 24)
                .background(RoundedRectangle(cornerRadius: 6, style: .continuous).fill(p.card))
                .overlay(RoundedRectangle(cornerRadius: 6, style: .continuous).stroke(p.blue.opacity(0.45), lineWidth: 0.75))
            } else {
                ScopeSegmentedControl(selection: $model.scope)

                Spacer(minLength: 4)

                Text("\(managedCount)/\(allItems.count) managed")
                    .font(.system(size: 10.5, weight: .medium).monospacedDigit())
                    .foregroundColor(p.textTertiary)

                Button {
                    model.refreshLogs()
                    model.showLogsSheet = true
                } label: {
                    Image(systemName: "doc.text")
                        .font(.system(size: 11))
                        .foregroundColor(p.textSecondary)
                        .frame(width: 22, height: 22)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .help("Live Logs (⌘L)")

                if !model.trafficApps.isEmpty {
                    Button {
                        model.clearTrafficStats()
                    } label: {
                        Image(systemName: "trash")
                            .font(.system(size: 10.5))
                            .foregroundColor(p.textSecondary)
                            .frame(width: 22, height: 22)
                            .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .help("Clear Traffic Stats (⌘K)")
                }
            }
        }
        .padding(.horizontal, 12)
        .frame(height: 34)
        .background(p.chrome.opacity(0.65))
    }

    private func applicationsInstallBanner(p: RforPalette) -> some View {
        HStack(spacing: 8) {
            Image(systemName: "folder.badge.questionmark")
                .font(.system(size: 12))
                .foregroundColor(p.orangeDot)
            Text("Move rfor to /Applications to activate.")
                .font(.system(size: 11.5))
                .foregroundColor(p.textPrimary)
            Spacer()
            Button {
                NSWorkspace.shared.open(URL(fileURLWithPath: "/Applications"))
                NSWorkspace.shared.activateFileViewerSelecting([Bundle.main.bundleURL])
            } label: {
                Text("Reveal")
                    .font(.system(size: 11, weight: .semibold))
                    .foregroundColor(.white)
                    .padding(.horizontal, 9)
                    .frame(height: 22)
                    .background(RoundedRectangle(cornerRadius: 5.5, style: .continuous).fill(p.orangeDot))
            }
            .buttonStyle(.plain)
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 7)
        .background(p.orangeDot.opacity(p.isDark ? 0.14 : 0.08))
    }

    private func extensionActivationBanner(p: RforPalette) -> some View {
        HStack(spacing: 8) {
            Image(systemName: "exclamationmark.shield.fill")
                .font(.system(size: 12))
                .foregroundColor(p.orangeDot)
            Text("System extension needs activation.")
                .font(.system(size: 11.5))
                .foregroundColor(p.textPrimary)
            Spacer()
            Button {
                model.activateExtension()
            } label: {
                Text("Activate")
                    .font(.system(size: 11, weight: .semibold))
                    .foregroundColor(.white)
                    .padding(.horizontal, 9)
                    .frame(height: 22)
                    .background(RoundedRectangle(cornerRadius: 5.5, style: .continuous).fill(p.orangeDot))
            }
            .buttonStyle(.plain)
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 7)
        .background(p.orangeDot.opacity(p.isDark ? 0.14 : 0.08))
    }

    // MARK: - Main Content Area (Edge-to-Edge Compact List)

    @ViewBuilder
    private func mainContent(allItems: [UnifiedAppRowItem], filteredItems: [UnifiedAppRowItem], p: RforPalette) -> some View {
        if allItems.isEmpty {
            VStack(spacing: 12) {
                Spacer()
                AppMascotView(size: 64)
                VStack(spacing: 4) {
                    Text(model.isConnected ? "Waiting for App Traffic" : "Transparent Proxy Ready")
                        .font(.system(size: 14.5, weight: .semibold))
                        .foregroundColor(p.textPrimary)
                    Text("Drop any .app here or turn on the switch above to inspect and route apps.")
                        .font(.system(size: 12))
                        .foregroundColor(p.textSecondary)
                        .multilineTextAlignment(.center)
                        .frame(maxWidth: 300)
                }
                HStack(spacing: 8) {
                    if !model.isConnected {
                        Button {
                            model.startOrRestartProxy()
                        } label: {
                            Text("Start Proxy")
                                .font(.system(size: 12, weight: .semibold))
                                .foregroundColor(.white)
                                .padding(.horizontal, 12)
                                .frame(height: 28)
                                .background(RoundedRectangle(cornerRadius: 6.5, style: .continuous).fill(p.blue))
                                .shadow(color: p.blue.opacity(0.24), radius: 2, y: 1)
                        }
                        .buttonStyle(.plain)
                    }
                    Button {
                        model.showAddAppSheet = true
                    } label: {
                        Text("Add App…")
                            .font(.system(size: 12, weight: .medium))
                            .foregroundColor(p.textPrimary)
                            .padding(.horizontal, 12)
                            .frame(height: 28)
                            .background(RoundedRectangle(cornerRadius: 6.5, style: .continuous).fill(p.card))
                            .overlay(RoundedRectangle(cornerRadius: 6.5, style: .continuous).stroke(p.strongHairline, lineWidth: 0.5))
                    }
                    .buttonStyle(.plain)
                }
                .padding(.top, 2)
                Spacer()
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background(p.canvas)
        } else if filteredItems.isEmpty {
            VStack(spacing: 8) {
                Spacer()
                Image(systemName: "magnifyingglass")
                    .font(.system(size: 20, weight: .light))
                    .foregroundColor(p.textTertiary)
                Text("No matching apps")
                    .font(.system(size: 13, weight: .medium))
                    .foregroundColor(p.textSecondary)
                Button("Reset Filters") {
                    model.scope = .all
                    model.searchQuery = ""
                    showSearchBar = false
                }
                .buttonStyle(.link)
                .font(.system(size: 12))
                Spacer()
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background(p.canvas)
        } else {
            ScrollView {
                LazyVStack(spacing: 0) {
                    ForEach(Array(filteredItems.enumerated()), id: \.element.id) { idx, item in
                        let st = statusInfo(for: item, p: p)
                        let allowed = model.isItemAllowedByPolicy(item)
                        let expanded = model.selectedAppId == item.id
                        let totalBytes = (item.live?.tx_bytes ?? 0) + (item.live?.rx_bytes ?? 0)
                        let compactBytes = totalBytes > 0 ? Self.formatBytes(totalBytes) : nil
                        let fullBytes: String? = {
                            guard let live = item.live, totalBytes > 0 else { return nil }
                            return "↑\(Self.formatBytesDetailed(live.tx_bytes)) ↓\(Self.formatBytesDetailed(live.rx_bytes))"
                        }()
                        let itemFlows: [RecentFlowEntryDTO] = expanded
                            ? model.recentFlows.filter { $0.app_key == item.id }
                            : []

                        AppRowView(
                            item: item,
                            bundleIcon: model.realBundleIcon(for: item),
                            status: st,
                            allowed: allowed,
                            isExpanded: expanded,
                            compactBytes: compactBytes,
                            fullBytes: fullBytes,
                            flows: itemFlows,
                            outboundNames: model.outboundNames,
                            effectiveActionForFlow: { flow in
                                model.effectiveAction(for: flow)
                            },
                            hasRuleForHost: { target in
                                model.matchingRule(forHost: target) != nil
                            },
                            onSelect: {
                                withAnimation(.easeOut(duration: 0.16)) {
                                    model.selectedAppId = expanded ? nil : item.id
                                }
                            },
                            onToggleProxy: { proxied in
                                model.setAppProxied(
                                    identifier: item.identifier,
                                    displayName: item.displayName,
                                    exePath: item.exePath,
                                    bundlePath: item.bundlePath,
                                    proxied: proxied
                                )
                            },
                            onCopyIdentifier: {
                                NSPasteboard.general.clearContents()
                                NSPasteboard.general.setString(item.identifier, forType: .string)
                                model.showToast("Copied \(item.identifier)", isError: false)
                            },
                            onCycleFlowTarget: { flow in
                                model.cycleConnectionTarget(for: flow)
                            },
                            onSelectFlowTarget: { host, useSuffix, target in
                                model.setRouteTarget(forHost: host, useSuffix: useSuffix, target: target)
                            },
                            onRemoveFlowRule: { host in
                                model.removeCustomRule(forHost: host)
                            }
                        )

                        if idx < filteredItems.count - 1 {
                            let nextExpanded = model.selectedAppId == filteredItems[idx + 1].id
                            Rectangle()
                                .fill((expanded || nextExpanded) ? Color.clear : p.hairline.opacity(0.6))
                                .frame(height: 0.5)
                                .padding(.leading, 52)
                                .padding(.trailing, 14)
                        }
                    }
                }
                .padding(.vertical, 5)
            }
            .background(p.canvas)
        }
    }

    private func statusInfo(for item: UnifiedAppRowItem, p: RforPalette) -> (label: String, dot: Color, text: Color, filled: Bool, subtle: Bool) {
        let allowed = model.isItemAllowedByPolicy(item)
        if !allowed {
            return ("Bypassed", p.orangeDot, p.orange, false, false)
        }
        guard let live = item.live else {
            return ("Managed", p.blue, p.blue, true, false)
        }
        if live.last_action == "BYPASS_APP" {
            return ("Bypassed", p.orangeDot, p.orange, false, false)
        }
        let hasActiveManagedFlows = live.proxied_flows > 0 || live.direct_flows > 0 || live.dropped_flows > 0
        if hasActiveManagedFlows {
            return ("Managed", p.greenDot, p.green, true, false)
        }
        return ("Managed", p.blue, p.blue, true, false)
    }
}

// MARK: - Sheet 1: Add App / CLI Rule (⌘N) — Compact 430x400

struct AddAppSheetView: View {
    @ObservedObject var model: RforGuiModel
    @Environment(\.dismiss) private var dismiss
    @Environment(\.colorScheme) private var colorScheme
    @State private var manualRule = ""
    @State private var search = ""

    var body: some View {
        let p = RforPalette(isDark: colorScheme == .dark)
        let isAllow = model.appMode == .allowlistMode
        let candidates = model.installedApps.filter { app in
            let q = search.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            return q.isEmpty || app.name.lowercased().contains(q) || app.bundleId.lowercased().contains(q)
        }

        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Text(isAllow ? "Add Managed Apps" : "Add Bypassed Apps")
                    .font(.system(size: 14, weight: .semibold))
                    .foregroundColor(p.textPrimary)
                Spacer()
                Button {
                    dismiss()
                } label: {
                    Text("Done")
                        .font(.system(size: 11.5, weight: .medium))
                        .foregroundColor(p.textPrimary)
                        .padding(.horizontal, 10)
                        .frame(height: 24)
                        .background(RoundedRectangle(cornerRadius: 6, style: .continuous).fill(p.card))
                        .overlay(RoundedRectangle(cornerRadius: 6, style: .continuous).stroke(p.strongHairline, lineWidth: 0.5))
                }
                .buttonStyle(.plain)
                .keyboardShortcut(.escape, modifiers: [])
            }

            HStack(spacing: 6) {
                TextField("Bundle ID, process, or wildcard (e.g. curl)", text: $manualRule)
                    .textFieldStyle(.plain)
                    .font(.system(size: 12, design: .monospaced))
                    .padding(.horizontal, 8)
                    .frame(height: 26)
                    .background(RoundedRectangle(cornerRadius: 6, style: .continuous).fill(p.card))
                    .overlay(RoundedRectangle(cornerRadius: 6, style: .continuous).stroke(p.hairline, lineWidth: 0.5))
                    .onSubmit { submitManual() }
                let canAdd = !manualRule.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                Button {
                    submitManual()
                } label: {
                    Text("Add")
                        .font(.system(size: 11.5, weight: .semibold))
                        .foregroundColor(.white)
                        .padding(.horizontal, 10)
                        .frame(height: 26)
                        .background(RoundedRectangle(cornerRadius: 6, style: .continuous).fill(canAdd ? p.blue : p.blue.opacity(0.4)))
                }
                .buttonStyle(.plain)
                .disabled(!canAdd)

                Button {
                    pickAppPanel()
                } label: {
                    Text("Browse…")
                        .font(.system(size: 11.5, weight: .medium))
                        .foregroundColor(p.textPrimary)
                        .padding(.horizontal, 9)
                        .frame(height: 26)
                        .background(RoundedRectangle(cornerRadius: 6, style: .continuous).fill(p.card))
                        .overlay(RoundedRectangle(cornerRadius: 6, style: .continuous).stroke(p.strongHairline, lineWidth: 0.5))
                }
                .buttonStyle(.plain)
            }

            HStack(spacing: 6) {
                Image(systemName: "magnifyingglass")
                    .font(.system(size: 11))
                    .foregroundColor(p.textTertiary)
                TextField("Filter installed apps…", text: $search)
                    .textFieldStyle(.plain)
                    .font(.system(size: 11.5))
            }
            .padding(.horizontal, 8)
            .frame(height: 26)
            .background(RoundedRectangle(cornerRadius: 6, style: .continuous).fill(p.inputBg))
            .overlay(RoundedRectangle(cornerRadius: 6, style: .continuous).stroke(p.hairline, lineWidth: 0.5))

            List(candidates) { app in
                let probe = UnifiedAppRowItem(
                    id: app.bundleId,
                    displayName: app.name,
                    identifier: app.bundleId,
                    exePath: app.path,
                    bundlePath: app.path,
                    live: nil,
                    configuredOnly: true
                )
                let managed = model.isItemAllowedByPolicy(probe)
                HStack(spacing: 9) {
                    Image(nsImage: model.icon(forPath: app.path))
                        .resizable()
                        .interpolation(.high)
                        .frame(width: 24, height: 24)
                    VStack(alignment: .leading, spacing: 1) {
                        Text(app.name).font(.system(size: 12.5, weight: .medium)).foregroundColor(p.textPrimary)
                        Text(app.bundleId).font(.system(size: 10.5, design: .monospaced)).foregroundColor(p.textSecondary)
                    }
                    Spacer()
                    AppPolicyToggleSwitch(isOn: managed) { newValue in
                        model.setAppProxied(
                            identifier: app.bundleId,
                            displayName: app.name,
                            exePath: app.path,
                            proxied: newValue
                        )
                    }
                }
                .padding(.vertical, 1)
            }
            .listStyle(.inset)
            .clipShape(RoundedRectangle(cornerRadius: 8))
            .overlay(RoundedRectangle(cornerRadius: 8).stroke(p.hairline, lineWidth: 0.5))
        }
        .padding(16)
        .background(p.chrome)
        .frame(width: 430, height: 400)
    }

    private func submitManual() {
        let trimmed = manualRule.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        model.setAppProxied(
            identifier: trimmed,
            displayName: trimmed,
            proxied: model.appMode == .allowlistMode
        )
        manualRule = ""
    }

    private func pickAppPanel() {
        let panel = NSOpenPanel()
        panel.directoryURL = URL(fileURLWithPath: "/Applications")
        panel.canChooseFiles = true
        panel.allowsMultipleSelection = true
        if panel.runModal() == .OK {
            _ = model.handleDroppedFileURLs(panel.urls)
        }
    }
}

// MARK: - Sheet 1b: Routing Rules (⌘R) — Compact 440x430

struct RulesSheetView: View {
    @ObservedObject var model: RforGuiModel
    @Environment(\.dismiss) private var dismiss
    @Environment(\.colorScheme) private var colorScheme

    @State private var matchType: RoutingRuleMatchType = .domainSuffix
    @State private var patternInput: String = ""
    @State private var selectedTarget: String = "PROXY"
    @State private var filterText: String = ""

    private func targetColor(_ target: String, p: RforPalette) -> Color {
        switch target.uppercased() {
        case "PROXY": return p.green
        case "DROP": return p.pink
        case "DIRECT": return p.textSecondary
        default: return p.blue
        }
    }

    private func targetMenuPill(current: String, p: RforPalette, onPick: @escaping (String) -> Void) -> some View {
        let color = targetColor(current, p: p)
        return Menu {
            ForEach(model.outboundNames, id: \.self) { ob in
                Button {
                    onPick(ob)
                } label: {
                    HStack {
                        Text(ob)
                        if ob == current { Image(systemName: "checkmark") }
                    }
                }
            }
        } label: {
            (
                Text(current)
                    .font(.system(size: 10.5, weight: .semibold))
                    .foregroundColor(color)
                + Text(" ")
                + Text(Image(systemName: "chevron.down"))
                    .font(.system(size: 7.5, weight: .semibold))
                    .foregroundColor(color.opacity(0.75))
            )
            .padding(.horizontal, 7)
            .padding(.vertical, 3.5)
            .background(
                RoundedRectangle(cornerRadius: 5, style: .continuous)
                    .fill(color.opacity(p.isDark ? 0.18 : 0.11))
            )
            .overlay(
                RoundedRectangle(cornerRadius: 5, style: .continuous)
                    .stroke(color.opacity(0.28), lineWidth: 0.5)
            )
        }
        .menuStyle(.borderlessButton)
        .menuIndicator(.hidden)
        .fixedSize()
    }

    var body: some View {
        let p = RforPalette(isDark: colorScheme == .dark)
        let q = filterText.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let visibleRules = model.routingRules.filter { r in
            q.isEmpty
                || r.pattern.lowercased().contains(q)
                || r.target.lowercased().contains(q)
                || r.type.lowercased().contains(q)
        }
        let canAdd = !patternInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty

        VStack(alignment: .leading, spacing: 11) {
            HStack(spacing: 6) {
                Text("Routing Rules")
                    .font(.system(size: 14.5, weight: .semibold))
                    .foregroundColor(p.textPrimary)
                Text("\(model.routingRules.count)")
                    .font(.system(size: 10.5, weight: .semibold).monospacedDigit())
                    .foregroundColor(p.textSecondary)
                    .padding(.horizontal, 6)
                    .padding(.vertical, 1.5)
                    .background(Capsule().fill(p.inputBg))
                Spacer()
                Button {
                    dismiss()
                } label: {
                    Text("Done")
                        .font(.system(size: 11.5, weight: .medium))
                        .foregroundColor(p.textPrimary)
                        .padding(.horizontal, 10)
                        .frame(height: 24)
                        .background(RoundedRectangle(cornerRadius: 6, style: .continuous).fill(p.card))
                        .overlay(RoundedRectangle(cornerRadius: 6, style: .continuous).stroke(p.strongHairline, lineWidth: 0.5))
                }
                .buttonStyle(.plain)
                .keyboardShortcut(.escape, modifiers: [])
            }

            // Default fallback target card
            HStack(spacing: 8) {
                VStack(alignment: .leading, spacing: 1) {
                    Text("Default Route")
                        .font(.system(size: 12, weight: .medium))
                        .foregroundColor(p.textPrimary)
                    Text("Fallback outbound for unmatched domains & IPs")
                        .font(.system(size: 10.5))
                        .foregroundColor(p.textSecondary)
                }
                Spacer()
                targetMenuPill(current: model.defaultRouteTarget, p: p) { picked in
                    model.setDefaultRouteTarget(picked)
                }
            }
            .padding(.horizontal, 11)
            .padding(.vertical, 8.5)
            .background(RoundedRectangle(cornerRadius: 8, style: .continuous).fill(p.card))
            .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).stroke(p.hairline, lineWidth: 0.5))

            // Quick add rule row
            HStack(spacing: 5) {
                Menu {
                    ForEach(RoutingRuleMatchType.allCases) { t in
                        Button {
                            matchType = t
                        } label: {
                            HStack {
                                Text("\(t.shortLabel) (\(t.rawValue))")
                                if matchType == t { Image(systemName: "checkmark") }
                            }
                        }
                    }
                } label: {
                    (
                        Text(matchType.shortLabel)
                            .font(.system(size: 10.5, weight: .semibold))
                            .foregroundColor(p.textPrimary)
                        + Text(" ")
                        + Text(Image(systemName: "chevron.down"))
                            .font(.system(size: 7.5, weight: .semibold))
                            .foregroundColor(p.textSecondary)
                    )
                    .padding(.horizontal, 7)
                    .frame(height: 26)
                    .background(RoundedRectangle(cornerRadius: 6, style: .continuous).fill(p.card))
                    .overlay(RoundedRectangle(cornerRadius: 6, style: .continuous).stroke(p.strongHairline, lineWidth: 0.5))
                }
                .menuStyle(.borderlessButton)
                .menuIndicator(.hidden)
                .fixedSize()

                TextField(matchType.placeholder, text: $patternInput)
                    .textFieldStyle(.plain)
                    .font(.system(size: 11.5, design: .monospaced))
                    .padding(.horizontal, 8)
                    .frame(height: 26)
                    .background(RoundedRectangle(cornerRadius: 6, style: .continuous).fill(p.card))
                    .overlay(RoundedRectangle(cornerRadius: 6, style: .continuous).stroke(p.hairline, lineWidth: 0.5))
                    .onSubmit { submitNewRule() }

                targetMenuPill(current: selectedTarget, p: p) { picked in
                    selectedTarget = picked
                }

                Button {
                    submitNewRule()
                } label: {
                    Text("Add")
                        .font(.system(size: 11.5, weight: .semibold))
                        .foregroundColor(.white)
                        .padding(.horizontal, 9)
                        .frame(height: 26)
                        .background(RoundedRectangle(cornerRadius: 6, style: .continuous).fill(canAdd ? p.blue : p.blue.opacity(0.4)))
                }
                .buttonStyle(.plain)
                .disabled(!canAdd)
            }

            if model.routingRules.count > 5 {
                HStack(spacing: 6) {
                    Image(systemName: "magnifyingglass")
                        .font(.system(size: 10.5))
                        .foregroundColor(p.textTertiary)
                    TextField("Filter rules…", text: $filterText)
                        .textFieldStyle(.plain)
                        .font(.system(size: 11.5))
                }
                .padding(.horizontal, 8)
                .frame(height: 24)
                .background(RoundedRectangle(cornerRadius: 6, style: .continuous).fill(p.inputBg))
                .overlay(RoundedRectangle(cornerRadius: 6, style: .continuous).stroke(p.hairline, lineWidth: 0.5))
            }

            // Scrollable rules list
            if visibleRules.isEmpty {
                VStack(spacing: 6) {
                    Spacer()
                    Text(model.routingRules.isEmpty ? "No custom domain rules yet" : "No matching rules")
                        .font(.system(size: 12, weight: .medium))
                        .foregroundColor(p.textSecondary)
                    Text("Add a domain above or click any recent connection to route it.")
                        .font(.system(size: 10.5))
                        .foregroundColor(p.textTertiary)
                        .multilineTextAlignment(.center)
                    Spacer()
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
                .background(RoundedRectangle(cornerRadius: 8, style: .continuous).fill(p.card))
                .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).stroke(p.hairline, lineWidth: 0.5))
            } else {
                ScrollView {
                    LazyVStack(spacing: 0) {
                        ForEach(Array(visibleRules.enumerated()), id: \.element.id) { idx, rule in
                            HStack(spacing: 7) {
                                Text(rule.shortTypeBadge)
                                    .font(.system(size: 9, weight: .semibold, design: .monospaced))
                                    .foregroundColor(p.textSecondary)
                                    .padding(.horizontal, 5)
                                    .padding(.vertical, 2)
                                    .background(RoundedRectangle(cornerRadius: 3.5).fill(p.inputBg))
                                    .frame(width: 54, alignment: .center)

                                Text(rule.pattern)
                                    .font(.system(size: 11.5, design: .monospaced))
                                    .foregroundColor(p.textPrimary)
                                    .lineLimit(1)
                                    .truncationMode(.middle)
                                    .textSelection(.enabled)

                                Spacer(minLength: 4)

                                targetMenuPill(current: rule.target, p: p) { picked in
                                    model.updateRoutingRuleTarget(id: rule.id, target: picked)
                                }

                                Button {
                                    model.removeRoutingRule(id: rule.id)
                                } label: {
                                    Image(systemName: "xmark")
                                        .font(.system(size: 9, weight: .semibold))
                                        .foregroundColor(p.textTertiary)
                                        .frame(width: 18, height: 18)
                                        .contentShape(Rectangle())
                                }
                                .buttonStyle(.plain)
                                .help("Remove rule")
                            }
                            .padding(.horizontal, 10)
                            .padding(.vertical, 6.5)

                            if idx < visibleRules.count - 1 {
                                Rectangle()
                                    .fill(p.hairline)
                                    .frame(height: 0.5)
                                    .padding(.leading, 10)
                            }
                        }
                    }
                }
                .background(RoundedRectangle(cornerRadius: 8, style: .continuous).fill(p.card))
                .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous).stroke(p.hairline, lineWidth: 0.5))
            }
        }
        .padding(16)
        .background(p.chrome)
        .frame(width: 440, height: 430)
        .onAppear {
            if !model.outboundNames.contains(selectedTarget) {
                selectedTarget = model.outboundNames.first ?? "PROXY"
            }
        }
    }

    private func submitNewRule() {
        let trimmed = patternInput.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        model.addRoutingRule(type: matchType, rawPattern: trimmed, target: selectedTarget)
        patternInput = ""
    }
}

// MARK: - Sheet 2: Settings & Advanced YAML (⌘,) — Compact 440px

struct SettingsSheetView: View {
    @ObservedObject var model: RforGuiModel
    @Environment(\.dismiss) private var dismiss
    @Environment(\.colorScheme) private var colorScheme
    @State private var showRawYaml = false

    var body: some View {
        let p = RforPalette(isDark: colorScheme == .dark)

        VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 6) {
                Text("Settings")
                    .font(.system(size: 14.5, weight: .semibold))
                    .foregroundColor(p.textPrimary)
                Spacer()
                Button {
                    model.openConfigFile()
                } label: {
                    Text("Import YAML…")
                        .font(.system(size: 11.5, weight: .medium))
                        .foregroundColor(p.textPrimary)
                        .padding(.horizontal, 9)
                        .frame(height: 24)
                        .background(RoundedRectangle(cornerRadius: 6, style: .continuous).fill(p.card))
                        .overlay(RoundedRectangle(cornerRadius: 6, style: .continuous).stroke(p.strongHairline, lineWidth: 0.5))
                }
                .buttonStyle(.plain)

                Button {
                    dismiss()
                } label: {
                    Text("Close")
                        .font(.system(size: 11.5, weight: .medium))
                        .foregroundColor(p.textPrimary)
                        .padding(.horizontal, 9)
                        .frame(height: 24)
                        .background(RoundedRectangle(cornerRadius: 6, style: .continuous).fill(p.card))
                        .overlay(RoundedRectangle(cornerRadius: 6, style: .continuous).stroke(p.strongHairline, lineWidth: 0.5))
                }
                .buttonStyle(.plain)
                .keyboardShortcut(.escape, modifiers: [])
            }

            VStack(spacing: 0) {
                settingsRow(label: "Upstream", p: p) {
                    TextField("socks5://127.0.0.1:1080", text: $model.upstreamProxyUrl)
                        .textFieldStyle(.plain)
                        .font(.system(size: 12, design: .monospaced))
                        .padding(.horizontal, 8)
                        .frame(height: 26)
                        .background(RoundedRectangle(cornerRadius: 6, style: .continuous).fill(p.inputBg))
                        .overlay(RoundedRectangle(cornerRadius: 6, style: .continuous).stroke(p.hairline, lineWidth: 0.5))
                        .onChange(of: model.upstreamProxyUrl) { _ in model.syncStructuredFieldsIntoYaml() }
                }

                insetDivider(p: p)

                settingsRow(label: "Ports", p: p) {
                    TextField("80, 443 (empty = all)", text: $model.interceptPorts)
                        .textFieldStyle(.plain)
                        .font(.system(size: 12, design: .monospaced))
                        .padding(.horizontal, 8)
                        .frame(height: 26)
                        .background(RoundedRectangle(cornerRadius: 6, style: .continuous).fill(p.inputBg))
                        .overlay(RoundedRectangle(cornerRadius: 6, style: .continuous).stroke(p.hairline, lineWidth: 0.5))
                        .onChange(of: model.interceptPorts) { _ in model.syncStructuredFieldsIntoYaml() }
                }

                insetDivider(p: p)

                VStack(alignment: .leading, spacing: 6) {
                    HStack {
                        VStack(alignment: .leading, spacing: 1) {
                            Text("Intercept UDP (DNS / QUIC)")
                                .font(.system(size: 12, weight: .medium))
                                .foregroundColor(p.textPrimary)
                            Text("Route UDP 53 & 443 flows through rfor")
                                .font(.system(size: 10.5))
                                .foregroundColor(p.textSecondary)
                        }
                        Spacer()
                        CompactToggleSwitch(isOn: $model.udpEnabled, tint: p.blue)
                            .onChange(of: model.udpEnabled) { newVal in
                                model.handleUdpToggleChanged(newVal)
                            }
                    }

                    if model.udpEnabled && !model.portsCover(53) {
                        HStack(spacing: 6) {
                            Image(systemName: "exclamationmark.triangle.fill")
                                .font(.system(size: 10))
                                .foregroundColor(p.orange)
                            Text("Add port 53 to Ports so DNS interception & NXDOMAIN DROP take effect.")
                                .font(.system(size: 10))
                                .foregroundColor(p.orange)
                            Spacer(minLength: 4)
                            Button("Add 53") {
                                model.ensurePortIncluded(53)
                                model.showToast("Added port 53 to Ports", isError: false)
                            }
                            .buttonStyle(.plain)
                            .font(.system(size: 10, weight: .semibold))
                            .foregroundColor(p.blue)
                        }
                    }
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 9)

                insetDivider(p: p)

                HStack {
                    VStack(alignment: .leading, spacing: 1) {
                        Text("Reply NXDOMAIN for DROP")
                            .font(.system(size: 12, weight: .medium))
                            .foregroundColor(p.textPrimary)
                        Text(model.udpEnabled
                             ? "Reject blocked domains at DNS lookup time"
                             : "Reject blocked domains at DNS lookup time (requires Intercept UDP)")
                            .font(.system(size: 10.5))
                            .foregroundColor(p.textSecondary)
                    }
                    Spacer()
                    CompactToggleSwitch(isOn: $model.dnsDropNxdomain, tint: p.blue)
                        .onChange(of: model.dnsDropNxdomain) { _ in model.syncStructuredFieldsIntoYaml() }
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 9)

                insetDivider(p: p)

                VStack(alignment: .leading, spacing: 7) {
                    HStack(spacing: 6) {
                        Text("Bypass CIDRs")
                            .font(.system(size: 12, weight: .medium))
                            .foregroundColor(p.textPrimary)
                            .frame(width: 90, alignment: .leading)
                        TextField("10.0.0.0/8", text: $model.newBypassCidr)
                            .textFieldStyle(.plain)
                            .font(.system(size: 12, design: .monospaced))
                            .padding(.horizontal, 8)
                            .frame(height: 26)
                            .background(RoundedRectangle(cornerRadius: 6, style: .continuous).fill(p.inputBg))
                            .overlay(RoundedRectangle(cornerRadius: 6, style: .continuous).stroke(p.hairline, lineWidth: 0.5))
                            .onSubmit { model.addBypassCidr() }
                        Button {
                            model.addBypassCidr()
                        } label: {
                            Text("Add")
                                .font(.system(size: 11.5, weight: .medium))
                                .foregroundColor(p.textPrimary)
                                .padding(.horizontal, 9)
                                .frame(height: 26)
                                .background(RoundedRectangle(cornerRadius: 6, style: .continuous).fill(p.inputBg))
                                .overlay(RoundedRectangle(cornerRadius: 6, style: .continuous).stroke(p.strongHairline, lineWidth: 0.5))
                        }
                        .buttonStyle(.plain)
                    }

                    if !model.bypassCidrs.isEmpty {
                        HStack(spacing: 5) {
                            Spacer().frame(width: 91)
                            ForEach(model.bypassCidrs, id: \.self) { cidr in
                                HStack(spacing: 4) {
                                    Text(cidr)
                                        .font(.system(size: 10.5, weight: .medium, design: .monospaced))
                                        .foregroundColor(p.textPrimary)
                                    Button { model.removeBypassCidr(cidr) } label: {
                                        Image(systemName: "xmark")
                                            .font(.system(size: 8, weight: .bold))
                                            .foregroundColor(p.textSecondary)
                                    }
                                    .buttonStyle(.plain)
                                }
                                .padding(.horizontal, 7)
                                .padding(.vertical, 3.5)
                                .background(Capsule().fill(p.inputBg))
                                .overlay(Capsule().stroke(p.hairline, lineWidth: 0.5))
                            }
                            Spacer()
                        }
                    }
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 9)

                insetDivider(p: p)

                HStack(spacing: 8) {
                    VStack(alignment: .leading, spacing: 1) {
                        Text("Geo Databases")
                            .font(.system(size: 12, weight: .medium))
                            .foregroundColor(p.textPrimary)
                        Text("geosite.dat & geoip.dat · \(model.geoStatusText)")
                            .font(.system(size: 10.5))
                            .foregroundColor(p.textSecondary)
                    }
                    Spacer()
                    Button {
                        model.revealGeoDirectory()
                    } label: {
                        Image(systemName: "folder")
                            .font(.system(size: 11.5))
                            .foregroundColor(p.textSecondary)
                            .frame(width: 24, height: 24)
                            .background(RoundedRectangle(cornerRadius: 6, style: .continuous).fill(p.inputBg))
                            .overlay(RoundedRectangle(cornerRadius: 6, style: .continuous).stroke(p.strongHairline, lineWidth: 0.5))
                    }
                    .buttonStyle(.plain)
                    .help("Open local geo override folder (~/Library/Application Support/rfor/geo)")

                    Button {
                        model.updateGeoDatabases()
                    } label: {
                        Text(model.isUpdatingGeo ? "Updating…" : "Update")
                            .font(.system(size: 11.5, weight: .medium))
                            .foregroundColor(p.textPrimary)
                            .padding(.horizontal, 9)
                            .frame(height: 24)
                            .background(RoundedRectangle(cornerRadius: 6, style: .continuous).fill(p.inputBg))
                            .overlay(RoundedRectangle(cornerRadius: 6, style: .continuous).stroke(p.strongHairline, lineWidth: 0.5))
                    }
                    .buttonStyle(.plain)
                    .disabled(model.isUpdatingGeo)
                }
                .padding(.horizontal, 12)
                .padding(.vertical, 9)
            }
            .background(RoundedRectangle(cornerRadius: 9, style: .continuous).fill(p.card))
            .overlay(RoundedRectangle(cornerRadius: 9, style: .continuous).stroke(p.hairline, lineWidth: 0.5))
            .shadow(color: .black.opacity(p.isDark ? 0.16 : 0.035), radius: 2.5, y: 1)

            DisclosureGroup("Advanced YAML Editor", isExpanded: $showRawYaml) {
                TextEditor(text: $model.yamlText)
                    .font(.system(size: 11.5, design: .monospaced))
                    .frame(height: 150)
                    .clipShape(RoundedRectangle(cornerRadius: 6))
                    .overlay(RoundedRectangle(cornerRadius: 6).stroke(p.hairline, lineWidth: 0.5))
                    .padding(.top, 5)
            }
            .font(.system(size: 12, weight: .medium))
            .foregroundColor(p.textPrimary)

            HStack {
                HStack(spacing: 6) {
                    Circle()
                        .fill(model.extensionEnabled ? p.greenDot : p.orangeDot)
                        .frame(width: 6.5, height: 6.5)
                    Text(model.extensionEnabled ? "Extension enabled" : "Needs activation")
                        .font(.system(size: 11.5))
                        .foregroundColor(p.textSecondary)
                    if !model.extensionEnabled {
                        Button("Activate") { model.activateExtension() }
                            .buttonStyle(.link)
                            .font(.system(size: 11.5, weight: .medium))
                    }
                }
                Spacer()
                Button {
                    if let err = validateRforAppNeModeConfig(model.yamlText) {
                        model.showToast(err, isError: true)
                        return
                    }
                    model.parseFieldsFromYaml()
                    model.startOrRestartProxy()
                    dismiss()
                } label: {
                    Text("Apply & Restart")
                        .font(.system(size: 12, weight: .semibold))
                        .foregroundColor(.white)
                        .padding(.horizontal, 12)
                        .frame(height: 28)
                        .background(RoundedRectangle(cornerRadius: 6.5, style: .continuous).fill(p.blue))
                        .shadow(color: p.blue.opacity(0.24), radius: 2, y: 1)
                }
                .buttonStyle(.plain)
            }
        }
        .padding(16)
        .background(p.chrome)
        .frame(width: 440)
    }

    private func settingsRow<Content: View>(label: String, p: RforPalette, @ViewBuilder content: () -> Content) -> some View {
        HStack(spacing: 6) {
            Text(label)
                .font(.system(size: 12, weight: .medium))
                .foregroundColor(p.textPrimary)
                .frame(width: 90, alignment: .leading)
            content()
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 9)
    }

    private func insetDivider(p: RforPalette) -> some View {
        Rectangle()
            .fill(p.hairline)
            .frame(height: 0.5)
            .padding(.leading, 12)
    }
}

// MARK: - Sheet 3: Live Logs (⌘L) — Compact 540x380

struct LogsSheetView: View {
    @ObservedObject var model: RforGuiModel
    @Environment(\.dismiss) private var dismiss
    @Environment(\.colorScheme) private var colorScheme

    var body: some View {
        let p = RforPalette(isDark: colorScheme == .dark)

        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 6) {
                Text("Live Logs")
                    .font(.system(size: 14, weight: .semibold))
                    .foregroundColor(p.textPrimary)
                HStack(spacing: 4) {
                    Circle()
                        .fill(model.isConnected ? p.green : p.textTertiary)
                        .frame(width: 5.5, height: 5.5)
                    Text(model.isConnected ? "Live" : "Disconnected")
                        .font(.system(size: 10, weight: .medium))
                        .foregroundColor(model.isConnected ? p.textSecondary : p.textTertiary)
                }
                .padding(.horizontal, 6)
                .padding(.vertical, 2)
                .background(RoundedRectangle(cornerRadius: 4, style: .continuous).fill(p.inputBg))
                Spacer()
                HStack(spacing: 1.5) {
                    ForEach(LogFilterPreset.allCases) { preset in
                        let active = model.logFilter == preset
                        Button {
                            model.logFilter = preset
                        } label: {
                            Text(preset.rawValue)
                                .font(.system(size: 10.5, weight: active ? .semibold : .medium))
                                .foregroundColor(active ? p.textPrimary : p.textSecondary)
                                .padding(.horizontal, 7.5)
                                .frame(height: 20)
                                .background(
                                    Group {
                                        if active {
                                            RoundedRectangle(cornerRadius: 4.5, style: .continuous)
                                                .fill(p.isDark ? Color.white.opacity(0.14) : Color.white)
                                                .shadow(color: .black.opacity(p.isDark ? 0.25 : 0.06), radius: 1.5, y: 0.8)
                                        }
                                    }
                                )
                        }
                        .buttonStyle(.plain)
                    }
                }
                .padding(2)
                .background(RoundedRectangle(cornerRadius: 6.5, style: .continuous).fill(p.inputBg))
                .overlay(RoundedRectangle(cornerRadius: 6.5, style: .continuous).stroke(p.hairline, lineWidth: 0.5))

                Button {
                    model.clearLogs()
                } label: {
                    Text("Clear")
                        .font(.system(size: 11.5, weight: .medium))
                        .foregroundColor(p.textPrimary)
                        .padding(.horizontal, 9)
                        .frame(height: 24)
                        .background(RoundedRectangle(cornerRadius: 6, style: .continuous).fill(p.card))
                        .overlay(RoundedRectangle(cornerRadius: 6, style: .continuous).stroke(p.strongHairline, lineWidth: 0.5))
                }
                .buttonStyle(.plain)

                Button {
                    dismiss()
                } label: {
                    Text("Close")
                        .font(.system(size: 11.5, weight: .medium))
                        .foregroundColor(p.textPrimary)
                        .padding(.horizontal, 9)
                        .frame(height: 24)
                        .background(RoundedRectangle(cornerRadius: 6, style: .continuous).fill(p.card))
                        .overlay(RoundedRectangle(cornerRadius: 6, style: .continuous).stroke(p.strongHairline, lineWidth: 0.5))
                }
                .buttonStyle(.plain)
                .keyboardShortcut(.escape, modifiers: [])
            }

            HStack(spacing: 6) {
                Image(systemName: "magnifyingglass")
                    .font(.system(size: 11))
                    .foregroundColor(p.textTertiary)
                TextField("Filter log entries…", text: $model.logSearch)
                    .textFieldStyle(.plain)
                    .font(.system(size: 11.5))
            }
            .padding(.horizontal, 8)
            .frame(height: 26)
            .background(RoundedRectangle(cornerRadius: 6, style: .continuous).fill(p.inputBg))
            .overlay(RoundedRectangle(cornerRadius: 6, style: .continuous).stroke(p.hairline, lineWidth: 0.5))

            let lines = model.filteredLogLines()
            Group {
                if lines.isEmpty {
                    VStack(spacing: 6) {
                        Image(systemName: model.isConnected ? "doc.text.magnifyingglass" : "bolt.slash")
                            .font(.system(size: 18, weight: .medium))
                            .foregroundColor(p.textTertiary)
                        Text(model.isConnected ? "No matching log entries" : "Proxy is disconnected")
                            .font(.system(size: 12, weight: .medium))
                            .foregroundColor(p.textSecondary)
                        if !model.isConnected {
                            Text("Start the proxy to stream live extension logs.")
                                .font(.system(size: 11))
                                .foregroundColor(p.textTertiary)
                        }
                    }
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                } else {
                    ScrollView {
                        LazyVStack(alignment: .leading, spacing: 3) {
                            ForEach(Array(lines.enumerated()), id: \.offset) { _, line in
                                Text(line)
                                    .font(.system(size: 10.5, design: .monospaced))
                                    .foregroundColor(line.contains("ERROR") ? p.pink : (line.contains("Outbound(PROXY)") ? p.green : p.textPrimary))
                                    .textSelection(.enabled)
                                    .frame(maxWidth: .infinity, alignment: .leading)
                            }
                        }
                        .padding(10)
                    }
                }
            }
            .background(RoundedRectangle(cornerRadius: 8).fill(p.canvas))
            .overlay(RoundedRectangle(cornerRadius: 8).stroke(p.hairline, lineWidth: 0.5))
        }
        .padding(16)
        .background(p.chrome)
        .frame(width: 540, height: 380)
        .onAppear {
            model.refreshLogs()
        }
    }
}

// MARK: - Compact Unified Window Helper & AppDelegate

final class RforMainWindow: NSWindow {
    private let topBarHeight: CGFloat = 46

    override func layoutIfNeeded() {
        super.layoutIfNeeded()
        centerTrafficLights()
    }

    func centerTrafficLights() {
        let buttons: [NSWindow.ButtonType] = [.closeButton, .miniaturizeButton, .zoomButton]
        let xOffsets: [CGFloat] = [16, 35, 54]
        for (idx, type) in buttons.enumerated() {
            guard let btn = standardWindowButton(type),
                  let container = btn.superview else { continue }
            if container.frame.height < topBarHeight {
                var cf = container.frame
                let delta = topBarHeight - cf.height
                cf.size.height = topBarHeight
                cf.origin.y -= delta
                container.frame = cf
            }
            var f = btn.frame
            f.origin.x = xOffsets[idx]
            f.origin.y = round((container.bounds.height - f.height) / 2.0)
            btn.frame = f
        }
    }
}

private func configureMainWindow(_ win: RforMainWindow) {
    win.title = "rfor"
    win.titleVisibility = .hidden
    win.titlebarAppearsTransparent = true
    win.isMovableByWindowBackground = true
    win.toolbar = nil
    win.centerTrafficLights()
}

final class RforGuiAppDelegate: NSObject, NSApplicationDelegate, NSWindowDelegate, NSMenuDelegate {
    let model = RforGuiModel()
    var window: RforMainWindow?
    var statusItem: NSStatusItem?
    var statusMenu: NSMenu?
    var statusHeaderItem: NSMenuItem?
    var openHideMenuItem: NSMenuItem?
    var toggleMenuItem: NSMenuItem?

    func windowDidResize(_ notification: Notification) {
        window?.centerTrafficLights()
    }

    func windowDidBecomeKey(_ notification: Notification) {
        window?.centerTrafficLights()
    }

    func windowShouldClose(_ sender: NSWindow) -> Bool {
        hideMainWindow()
        return false
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        setupMainMenu()
        setupStatusBarItem()
        openMainWindow()
        model.onStatusChange = { [weak self] connected in
            self?.updateStatusBarAppearance(connected: connected)
        }
        updateStatusBarAppearance(connected: model.isConnected)
    }

    private func setupMainMenu() {
        let mainMenu = NSMenu()

        // App menu
        let appMenuItem = NSMenuItem()
        let appMenu = NSMenu(title: "rfor")
        let closeItem = NSMenuItem(title: "Hide to Menu Bar", action: #selector(hideMainWindow), keyEquivalent: "w")
        closeItem.target = self
        appMenu.addItem(closeItem)
        appMenu.addItem(.separator())
        let quitItem = NSMenuItem(title: "Quit rfor", action: #selector(quitApp), keyEquivalent: "q")
        quitItem.target = self
        appMenu.addItem(quitItem)
        appMenuItem.submenu = appMenu
        mainMenu.addItem(appMenuItem)

        // Standard Edit menu so ⌘C / ⌘V / ⌘X / ⌘A / ⌘Z work natively in TextFields & TextEditor
        let editMenuItem = NSMenuItem()
        let editMenu = NSMenu(title: "Edit")
        editMenu.addItem(NSMenuItem(title: "Undo", action: Selector(("undo:")), keyEquivalent: "z"))
        let redo = NSMenuItem(title: "Redo", action: Selector(("redo:")), keyEquivalent: "z")
        redo.keyEquivalentModifierMask = [.command, .shift]
        editMenu.addItem(redo)
        editMenu.addItem(.separator())
        editMenu.addItem(NSMenuItem(title: "Cut", action: #selector(NSText.cut(_:)), keyEquivalent: "x"))
        editMenu.addItem(NSMenuItem(title: "Copy", action: #selector(NSText.copy(_:)), keyEquivalent: "c"))
        editMenu.addItem(NSMenuItem(title: "Paste", action: #selector(NSText.paste(_:)), keyEquivalent: "v"))
        editMenu.addItem(NSMenuItem(title: "Select All", action: #selector(NSText.selectAll(_:)), keyEquivalent: "a"))
        editMenuItem.submenu = editMenu
        mainMenu.addItem(editMenuItem)

        NSApp.mainMenu = mainMenu
    }

    private func setupStatusBarItem() {
        let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
        if let btn = item.button {
            let img = NSImage(systemSymbolName: "arrow.triangle.branch", accessibilityDescription: "rfor")
            img?.isTemplate = true
            btn.image = img
            btn.target = self
            btn.action = #selector(statusBarClicked(_:))
            btn.sendAction(on: [.leftMouseUp, .rightMouseUp])
        }

        let menu = NSMenu()
        menu.delegate = self

        let header = NSMenuItem(title: "rfor · Transparent Proxy Stopped", action: nil, keyEquivalent: "")
        header.isEnabled = false
        menu.addItem(header)
        self.statusHeaderItem = header
        menu.addItem(.separator())

        let openItem = NSMenuItem(title: "Open rfor", action: #selector(toggleMainWindow), keyEquivalent: "o")
        openItem.target = self
        menu.addItem(openItem)
        self.openHideMenuItem = openItem

        let toggleItem = NSMenuItem(title: "Start Transparent Proxy", action: #selector(toggleProxy), keyEquivalent: "t")
        toggleItem.target = self
        menu.addItem(toggleItem)
        self.toggleMenuItem = toggleItem

        menu.addItem(.separator())
        let quitItem = NSMenuItem(title: "Quit rfor", action: #selector(quitApp), keyEquivalent: "q")
        quitItem.target = self
        menu.addItem(quitItem)

        self.statusMenu = menu
        self.statusItem = item
    }

    @objc private func statusBarClicked(_ sender: NSStatusBarButton) {
        let event = NSApp.currentEvent
        let isRightClick = event?.type == .rightMouseUp
            || (event?.modifierFlags.contains(.control) == true)
        if isRightClick {
            showStatusMenu()
        } else {
            toggleMainWindow()
        }
    }

    private func showStatusMenu() {
        guard let item = statusItem, let menu = statusMenu else { return }
        openHideMenuItem?.title = (window?.isVisible == true) ? "Hide rfor" : "Open rfor"
        updateStatusBarAppearance(connected: model.isConnected)
        item.menu = menu
        item.button?.performClick(nil)
    }

    func menuDidClose(_ menu: NSMenu) {
        if statusItem?.menu === menu {
            statusItem?.menu = nil
        }
    }

    private func updateStatusBarAppearance(connected: Bool) {
        if let btn = statusItem?.button {
            let img = NSImage(systemSymbolName: "arrow.triangle.branch", accessibilityDescription: "rfor")
            img?.isTemplate = true
            btn.image = img
            btn.appearsDisabled = !connected
            btn.toolTip = connected
                ? "rfor — Transparent Proxy Active (Click to toggle, Right-click for menu)"
                : "rfor — Transparent Proxy Stopped (Click to toggle, Right-click for menu)"
        }
        statusHeaderItem?.title = connected ? "rfor · Transparent Proxy Active" : "rfor · Transparent Proxy Stopped"
        toggleMenuItem?.title = connected ? "Stop Transparent Proxy" : "Start Transparent Proxy"
    }

    @objc func toggleMainWindow() {
        if let win = window, win.isVisible && win.isKeyWindow {
            hideMainWindow()
        } else {
            openMainWindow()
        }
    }

    @objc func hideMainWindow() {
        window?.orderOut(nil)
        model.setWindowVisible(false)
        openHideMenuItem?.title = "Open rfor"
        NSApp.setActivationPolicy(.accessory)
    }

    @objc func openMainWindow() {
        let switchingFromAccessory = NSApp.activationPolicy() != .regular
        if switchingFromAccessory {
            NSApp.setActivationPolicy(.regular)
        }
        model.setWindowVisible(true)
        openHideMenuItem?.title = "Hide rfor"

        if let win = window {
            win.makeKeyAndOrderFront(nil)
            win.centerTrafficLights()
            NSApp.activate(ignoringOtherApps: true)
            if switchingFromAccessory {
                DispatchQueue.main.async {
                    win.makeKeyAndOrderFront(nil)
                    NSApp.activate(ignoringOtherApps: true)
                }
            }
            return
        }
        let win = RforMainWindow(
            contentRect: NSRect(x: 0, y: 0, width: 440, height: 480),
            styleMask: [.titled, .closable, .miniaturizable, .resizable, .fullSizeContentView],
            backing: .buffered,
            defer: false
        )
        win.isReleasedWhenClosed = false
        win.delegate = self
        configureMainWindow(win)
        win.center()
        win.contentView = NSHostingView(rootView: RforGuiRootView(model: model))
        win.makeKeyAndOrderFront(nil)
        win.centerTrafficLights()
        self.window = win
        NSApp.activate(ignoringOtherApps: true)
    }

    @objc func toggleProxy() {
        guard !model.isTransitioning else { return }
        if model.isConnected { model.stopProxy() } else { model.startOrRestartProxy() }
    }

    @objc func quitApp() {
        NSApp.terminate(nil)
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        openMainWindow()
        return true
    }

    func applicationDidBecomeActive(_ notification: Notification) {
        if window?.isVisible != true {
            openMainWindow()
        }
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        return false
    }
}

func runGuiApp() -> Never {
    let app = NSApplication.shared
    app.setActivationPolicy(.regular)
    let delegate = RforGuiAppDelegate()
    app.delegate = delegate
    app.run()
    exit(0)
}

private func saveWindowSnapshot(_ window: NSWindow, to path: String) {
    window.displayIfNeeded()
    guard let targetView = window.contentView?.superview ?? window.contentView else { return }
    targetView.layoutSubtreeIfNeeded()
    let bounds = targetView.bounds
    guard bounds.width > 0, bounds.height > 0,
          let rep = targetView.bitmapImageRepForCachingDisplay(in: bounds) else {
        return
    }
    targetView.cacheDisplay(in: bounds, to: rep)
    if let png = rep.representation(using: .png, properties: [:]) {
        try? png.write(to: URL(fileURLWithPath: path))
    }
}

func runGuiSnapshot(outDir: String, trafficJsonPath: String?) -> Never {
    try? FileManager.default.createDirectory(atPath: outDir, withIntermediateDirectories: true)
    let app = NSApplication.shared
    app.setActivationPolicy(.accessory)

    let model = RforGuiModel(isSnapshotPreview: true)
    model.isConnected = true
    model.extensionEnabled = true
    model.blocklist = ["rfor-upstream.bin"]
    if let jsonPath = trafficJsonPath,
       let data = try? Data(contentsOf: URL(fileURLWithPath: jsonPath)),
       let snap = try? JSONDecoder().decode(AppTrafficSnapshotDTO.self, from: data) {
        model.trafficApps = snap.apps
        model.recentFlows = snap.recent_flows
    }

    let win = RforMainWindow(
        contentRect: NSRect(x: 0, y: 0, width: 440, height: 480),
        styleMask: [.titled, .closable, .miniaturizable, .resizable, .fullSizeContentView],
        backing: .buffered,
        defer: false
    )
    configureMainWindow(win)
    win.contentView = NSHostingView(rootView: RforGuiRootView(model: model))
    win.orderFrontRegardless()
    win.centerTrafficLights()

    func pump(_ seconds: TimeInterval) {
        RunLoop.main.run(until: Date().addingTimeInterval(seconds))
        win.centerTrafficLights()
    }

    // 1. Compact Light - Default list
    win.appearance = NSAppearance(named: .aqua)
    pump(0.30)
    saveWindowSnapshot(win, to: (outDir as NSString).appendingPathComponent("01-light-compact.png"))

    // 2. Compact Light - Inline expanded row detail
    if let firstProxied = model.trafficApps.first(where: { $0.proxied_flows > 0 }) ?? model.trafficApps.first {
        model.selectedAppId = firstProxied.app_key
        pump(0.30)
        saveWindowSnapshot(win, to: (outDir as NSString).appendingPathComponent("02-light-expanded.png"))
    }

    // 3. Compact Dark - Default list
    model.selectedAppId = nil
    win.appearance = NSAppearance(named: .darkAqua)
    pump(0.30)
    saveWindowSnapshot(win, to: (outDir as NSString).appendingPathComponent("03-dark-compact.png"))

    // 4. Compact Dark - Inline expanded row detail
    if let firstProxied = model.trafficApps.first(where: { $0.proxied_flows > 0 }) ?? model.trafficApps.first {
        model.selectedAppId = firstProxied.app_key
        pump(0.30)
        saveWindowSnapshot(win, to: (outDir as NSString).appendingPathComponent("04-dark-expanded.png"))
    }

    // 5. Compact Light - Inline search active
    model.selectedAppId = nil
    model.searchQuery = "Safari"
    win.appearance = NSAppearance(named: .aqua)
    pump(0.25)
    saveWindowSnapshot(win, to: (outDir as NSString).appendingPathComponent("05-light-search.png"))
    model.searchQuery = ""

    // 6. Compact Settings sheet (440px)
    let settingsWin = NSWindow(
        contentRect: NSRect(x: 0, y: 0, width: 440, height: 390),
        styleMask: [.titled, .closable],
        backing: .buffered,
        defer: false
    )
    settingsWin.title = "Settings"
    settingsWin.appearance = NSAppearance(named: .aqua)
    settingsWin.contentView = NSHostingView(rootView: SettingsSheetView(model: model))
    settingsWin.orderFrontRegardless()
    pump(0.25)
    saveWindowSnapshot(settingsWin, to: (outDir as NSString).appendingPathComponent("06-light-settings.png"))
    settingsWin.close()

    // 6b. Compact Rules sheet (440x430)
    let rulesWin = NSWindow(
        contentRect: NSRect(x: 0, y: 0, width: 440, height: 430),
        styleMask: [.titled, .closable],
        backing: .buffered,
        defer: false
    )
    rulesWin.title = "Routing Rules"
    rulesWin.appearance = NSAppearance(named: .aqua)
    rulesWin.contentView = NSHostingView(rootView: RulesSheetView(model: model))
    rulesWin.orderFrontRegardless()
    pump(0.25)
    saveWindowSnapshot(rulesWin, to: (outDir as NSString).appendingPathComponent("08-light-rules.png"))
    rulesWin.close()

    // 7. Compact Empty state
    model.selectedAppId = nil
    model.isConnected = false
    model.trafficApps = []
    model.recentFlows = []
    model.blocklist = []
    model.allowlist = []
    win.appearance = NSAppearance(named: .aqua)
    pump(0.25)
    saveWindowSnapshot(win, to: (outDir as NSString).appendingPathComponent("07-light-empty.png"))

    win.close()
    exit(0)
}
