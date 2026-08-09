import Foundation
import os

/// Central log sink. Two outputs: (1) os.Logger per category (always on, survives Release builds, filterable in Console.app);
/// (2) optional host handler for in-app overlays and aetherctl stdout. No stdio fallback; install a handler for that.
public enum EngineLog {

    private static let sensitiveHeaderFieldNamePattern =
        #"(?:X-[A-Za-z0-9-]+|Cookie|Set-Cookie|(?:[A-Za-z0-9]+-)*(?:Authentication|Authorization|Authenticate|Credential|Signature|Secret|ApiKey|Api-Key|Token|Auth)(?:-[A-Za-z0-9]+)*)"#
    private static let headerLinePattern = try! NSRegularExpression(
        pattern: #"(?im)(?<![\"'])(?<![/:?&=])(?<!#EXT-)(\b"# + sensitiveHeaderFieldNamePattern + #"\s*:\s*).*$"#
    )
    private static let headerValuesContainerPattern = try! NSRegularExpression(
        pattern: #"(?i)(\b(?:request\s+)?(?:httpHeaders|headers)\b(?:\s+[A-Za-z][A-Za-z0-9_-]*=[^:\r\n|]+)*\s*[:=]\s*)(?=[\[\{]|(?:[\"']?[A-Za-z0-9-]+[\"']?\s*[:=]))[^\r\n]*"#
    )
    private static let headerContainerPattern = try! NSRegularExpression(
        pattern: #"(?i)(?<![A-Za-z0-9_-])(?<!#EXT-)([\"']?)("# + sensitiveHeaderFieldNamePattern + #")\1(\s*:\s*)(?:\"(?:\\.|[^\"\\\r\n])*\"|'(?:\\.|[^'\\\r\n])*'|[^,\]\}\r\n]+)"#
    )
    private static let headerEqualsContainerPattern = try! NSRegularExpression(
        pattern: #"(?i)(?<=[\{\[,;])(\s*)([\"']?)("# + sensitiveHeaderFieldNamePattern + #")\2(\s*=\s*)(?:\"(?:\\.|[^\"\\\r\n])*\"|'(?:\\.|[^'\\\r\n])*'|[^,;\]\}\r\n]+)"#
    )
    private static let requestLinePattern = try! NSRegularExpression(
        pattern: #"(?im)(\b(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|TRACE|CONNECT)\s+)(\S+)(\s+HTTP/[0-9]+(?:\.[0-9]+)?)"#
    )
    private static let namedSensitiveValuePattern = try! NSRegularExpression(
        pattern: #"(?i)(?<![A-Za-z0-9_-])([\"']?)(NSErrorFailingURLStringKey|uri|url|request-target|api[_-]?key|apikey|PlaySessionId|access[_-]?token|refresh[_-]?token|token|signature|sig)\1(?![A-Za-z0-9_-])(\s*[:=]\s*\(?)(?:\"(?:\\.|[^\"\\\r\n])*\"|'(?:\\.|[^'\\\r\n])*'|[^,\s\]\}\)]+)"#
    )
    private static let percentEncodedURLPattern = try! NSRegularExpression(
        pattern: #"(?i)\b[A-Z][A-Z0-9+.-]*%3A(?:%2F){2}[^\s<>\"']+"#
    )
    private static let absoluteURLPattern = try! NSRegularExpression(
        pattern: #"(?i)\b[A-Z][A-Z0-9+.-]*://[^\s<>\"']+"#
    )
    private static let schemeRelativeURLPattern = try! NSRegularExpression(
        pattern: #"(?i)(?<![:A-Z0-9+.-])//(?:[^\s<>\"'/?#@]+(?::[^\s<>\"'/?#@]*)?@)?(?:\[[0-9A-F:.]+\]|[A-Z0-9.-]+)(?::[0-9]+)?(?:[/?#][^\s<>\"']*)?"#
    )

    /// OSLog category (raw value = category string for Console.app filters).
    public enum Category: String, Sendable, CaseIterable {
        case engine       // session start/stop, lifecycle, cross-subsystem
        case ffmpeg       // FFmpegLogBridge av_log forwarding (AV_LOG_WARNING threshold by default)
        case session      // HLSVideoEngine orchestration: segment plan, cache, muxer resets
        case muxer        // HLSSegmentProducer internals: init segment, packet writes, flush
        case demux        // Demuxer/AVIOReader: source open, seek, packet reads
        case hlsServer = "hls.server"    // HLSLocalServer: incoming GETs, playlist, segment dispatch
        case audioBridge = "audio.bridge" // AudioBridge: decode->S16PCM->FLAC, PTS rebase, lifecycle
        case swPlayback = "sw.playback"   // SoftwarePlaybackHost pipeline: SoftwareVideoDecoder, HardwareVideoDecoder, SampleBufferRenderer
        case scrub        // seek diagnostics: backward-seek detection, reset reasons, A/V watermarks
    }

    /// Optional host handler for every diagnostic line (in-app overlay, aetherctl stdout).
    /// Called on whatever thread emitted the line; must be thread-safe and non-blocking.
    /// Lock-guarded: multi-word closure swap against concurrent reads is a data race.
    public static var handler: ((String) -> Void)? {
        get { handlerLock.lock(); defer { handlerLock.unlock() }; return _handler }
        set { handlerLock.lock(); _handler = newValue; handlerLock.unlock() }
    }
    private static let handlerLock = NSLock()
    nonisolated(unsafe) private static var _handler: ((String) -> Void)?

    public static let subsystem: String = "de.superuser404.AetherEngine"

    private static let loggers: [Category: Logger] = {
        var map: [Category: Logger] = [:]
        for cat in Category.allCases {
            map[cat] = Logger(subsystem: subsystem, category: cat.rawValue)
        }
        return map
    }()

    public enum Level: Sendable {
        /// Default: OSLog default level + host handler (in-app overlay, aetherctl stdout).
        case info
        /// Per-segment/per-request trace: OSLog .debug only, NOT mirrored to host handler.
        /// Retrieve with `log stream --level debug --predicate 'subsystem == "de.superuser404.AetherEngine"'`.
        case verbose
    }

    /// Emit under `.engine`. Kept for source compatibility; prefer the typed-category overload.
    public static func emit(_ line: String) {
        emit(line, category: .engine)
    }

    /// Emit under a specific category. `.public` privacy so Console shows the full string instead of `<private>`.
    public static func emit(_ line: String, category: Category) {
        let sanitizedLine = sanitizedForPublicLogging(line)
        loggers[category]?.log("\(sanitizedLine, privacy: .public)")
        handler?(sanitizedLine)
    }

    public static func emit(_ line: String, category: Category, level: Level) {
        let sanitizedLine = sanitizedForPublicLogging(line)
        switch level {
        case .info:
            loggers[category]?.log("\(sanitizedLine, privacy: .public)")
            handler?(sanitizedLine)
        case .verbose:
            loggers[category]?.debug("\(sanitizedLine, privacy: .public)")
        }
    }

    /// Removes credentials and request identities before a line crosses either public log boundary.
    /// This function deliberately has no logging or throwing path so it is safe to call from every diagnostic site.
    static func sanitizedForPublicLogging(_ line: String) -> String {
        var result = replacingMatches(
            in: line,
            matching: headerLinePattern,
            template: "$1<redacted>"
        )
        result = replacingMatches(
            in: result,
            matching: headerValuesContainerPattern,
            template: "$1<redacted-headers>"
        )
        result = replacingMatches(
            in: result,
            matching: headerContainerPattern,
            template: "$1$2$1$3<redacted>"
        )
        result = replacingMatches(
            in: result,
            matching: headerEqualsContainerPattern,
            template: "$1$2$3$2$4<redacted>"
        )
        result = replacingMatches(
            in: result,
            matching: requestLinePattern,
            template: "$1<redacted-request-target>$3"
        )
        result = replacingURLMatches(in: result, matching: percentEncodedURLPattern, percentEncoded: true)
        result = replacingURLMatches(in: result, matching: absoluteURLPattern, percentEncoded: false)
        result = replacingURLMatches(in: result, matching: schemeRelativeURLPattern, percentEncoded: false)
        return replacingMatches(
            in: result,
            matching: namedSensitiveValuePattern,
            template: "$1$2$1$3<redacted>"
        )
    }

    private static func replacingMatches(
        in line: String,
        matching pattern: NSRegularExpression,
        template: String
    ) -> String {
        pattern.stringByReplacingMatches(
            in: line,
            range: NSRange(line.startIndex..<line.endIndex, in: line),
            withTemplate: template
        )
    }

    private static func replacingURLMatches(
        in line: String,
        matching pattern: NSRegularExpression,
        percentEncoded: Bool
    ) -> String {
        let matches = pattern.matches(
            in: line,
            range: NSRange(line.startIndex..<line.endIndex, in: line)
        )
        guard !matches.isEmpty else { return line }

        var result = line
        for match in matches.reversed() {
            guard let range = Range(match.range, in: result) else { continue }
            let matchedToken = String(result[range])
            let (urlToken, trailingPunctuation) = splittingTrailingPunctuation(from: matchedToken)
            let decodedToken = percentEncoded ? repeatedlyRemovingPercentEncoding(from: urlToken) : urlToken
            let replacement = sanitizedURLToken(decodedToken) + trailingPunctuation
            result.replaceSubrange(range, with: replacement)
        }
        return result
    }

    private static func repeatedlyRemovingPercentEncoding(from token: String) -> String {
        var decoded = token
        for _ in 0..<3 {
            guard let next = decoded.removingPercentEncoding, next != decoded else { break }
            decoded = next
        }
        return decoded
    }

    private static func splittingTrailingPunctuation(from token: String) -> (String, String) {
        var urlToken = token
        var suffix = ""

        while let last = urlToken.last, shouldDetach(last, from: urlToken) {
            urlToken.removeLast()
            suffix.insert(last, at: suffix.startIndex)
        }
        return (urlToken, suffix)
    }

    private static func shouldDetach(_ character: Character, from token: String) -> Bool {
        if ".,;:!?".contains(character) {
            return true
        }

        let matchingPair: (open: Character, close: Character)? = switch character {
        case ")": ("(", ")")
        case "]": ("[", "]")
        case "}": ("{", "}")
        default: nil
        }
        guard let matchingPair else { return false }
        return token.filter { $0 == matchingPair.close }.count > token.filter { $0 == matchingPair.open }.count
    }

    private static func sanitizedURLToken(_ token: String) -> String {
        let isSchemeRelative = token.hasPrefix("//")
        let parseableToken = isSchemeRelative ? "https:\(token)" : token
        guard
            let components = URLComponents(string: parseableToken),
            let host = components.host,
            !host.isEmpty
        else {
            return "<redacted-url>"
        }

        let unwrappedHost: String
        if host.hasPrefix("["), host.hasSuffix("]") {
            unwrappedHost = String(host.dropFirst().dropLast())
        } else {
            unwrappedHost = host
        }
        let formattedHost = unwrappedHost.contains(":") ? "[\(unwrappedHost)]" : unwrappedHost
        let portSuffix: String
        if let port = components.port, (1...65_535).contains(port) {
            portSuffix = ":\(port)"
        } else {
            portSuffix = ""
        }

        if isSchemeRelative {
            return "//\(formattedHost)\(portSuffix)"
        }
        guard let scheme = components.scheme, !scheme.isEmpty else {
            return "<redacted-url>"
        }
        return "\(scheme)://\(formattedHost)\(portSuffix)"
    }
}
