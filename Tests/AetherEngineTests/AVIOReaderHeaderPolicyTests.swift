import Foundation
import Testing
@testable import AetherEngine

/// M3.5a 的源码合同读取器。运行时 seam 只能证明 helper 的结果，不能证明真实请求族
/// 确实经过该 helper；这些检查在生产接线被绕开、重复或移动到错误顺序时确定性失败。
enum M35ASourceContract {
    enum ContractError: Error, CustomStringConvertible {
        case missingSource(String)
        case ambiguousMarker(String, count: Int)
        case missingBody(String)
        case missingOrderedSnippet(String, after: String?)
        case unexpectedCount(String, expected: Int, actual: Int)

        var description: String {
            switch self {
            case .missingSource(let path):
                return "找不到生产源码：\(path)"
            case .ambiguousMarker(let marker, let count):
                return "源码标记必须唯一（实际 \(count) 次）：\(marker)"
            case .missingBody(let marker):
                return "无法提取源码体：\(marker)"
            case .missingOrderedSnippet(let snippet, let previous):
                return "源码接线缺失或顺序错误：\(snippet)，前置片段：\(previous ?? "无")"
            case .unexpectedCount(let snippet, let expected, let actual):
                return "源码片段数量错误：\(snippet)，期望 \(expected)，实际 \(actual)"
            }
        }
    }

    private static let repositoryRoot = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent()
        .deletingLastPathComponent()
        .deletingLastPathComponent()

    static func source(_ relativePath: String) throws -> String {
        let url = repositoryRoot.appendingPathComponent(relativePath)
        guard FileManager.default.fileExists(atPath: url.path) else {
            throw ContractError.missingSource(url.path)
        }
        return try String(contentsOf: url, encoding: .utf8)
    }

    /// 以唯一声明为起点做括号配平，只检查该真实函数/类型体，避免同文件其他 seam 假覆盖。
    static func body(containing uniqueMarker: String, in source: String) throws -> String {
        let markerCount = occurrences(of: uniqueMarker, in: source)
        guard markerCount == 1 else {
            throw ContractError.ambiguousMarker(uniqueMarker, count: markerCount)
        }
        guard let markerRange = source.range(of: uniqueMarker),
              let openingBrace = source[markerRange.upperBound...].firstIndex(of: "{") else {
            throw ContractError.missingBody(uniqueMarker)
        }

        var depth = 0
        var cursor = openingBrace
        while cursor < source.endIndex {
            switch source[cursor] {
            case "{": depth += 1
            case "}":
                depth -= 1
                if depth == 0 {
                    return String(source[openingBrace...cursor])
                }
            default: break
            }
            cursor = source.index(after: cursor)
        }
        throw ContractError.missingBody(uniqueMarker)
    }

    static func requireOrdered(_ snippets: [String], in body: String) throws {
        var remainder = body[...]
        var previous: String?
        for snippet in snippets {
            guard let range = remainder.range(of: snippet) else {
                throw ContractError.missingOrderedSnippet(snippet, after: previous)
            }
            remainder = remainder[range.upperBound...]
            previous = snippet
        }
    }

    static func requireCount(_ expected: Int, of snippet: String, in source: String) throws {
        let actual = occurrences(of: snippet, in: source)
        guard actual == expected else {
            throw ContractError.unexpectedCount(snippet, expected: expected, actual: actual)
        }
    }

    private static func occurrences(of snippet: String, in source: String) -> Int {
        guard !snippet.isEmpty else { return 0 }
        return source.components(separatedBy: snippet).count - 1
    }
}

/// M3.5a：AVIO 的 probe、persistent、chunk、tail、detour 和 cached-direct
/// 请求都在设置各自 method/range 后进入同一个 Header 策略入口。
struct AVIOReaderHeaderPolicyTests {
    private let source = URL(string: "https://media.example:8443/video.mkv")!
    private let sameAuthority = URL(string: "https://media.example:8443/resolved.mkv")!
    private let cdn = URL(string: "https://cdn.example/object.mkv?sig=abc")!

    private var headers: [String: String] {
        [
            "Authorization": "Bearer secret",
            "Cookie": "session=secret",
            "X-Emby-Future-Token": "emby-secret",
            "X-MediaBrowser-Custom": "browser-secret",
            "X-Custom": "custom-secret",
            "Accept": "video/*",
            "Accept-Encoding": "identity",
            "User-Agent": "EmbyHub/1.0",
        ]
    }

    @Test("First-hop AVIO requests retain all caller headers")
    func firstHopKeepsAllHeaders() {
        let reader = AVIOReader(url: source, extraHeaders: headers)
        let request = reader.authorizedRequestForTesting(
            targetURL: source,
            range: "bytes=0-1"
        )
        #expect(request.value(forHTTPHeaderField: "Authorization") == "Bearer secret")
        #expect(request.value(forHTTPHeaderField: "Cookie") == "session=secret")
        #expect(request.value(forHTTPHeaderField: "X-Custom") == "custom-secret")
        #expect(request.value(forHTTPHeaderField: "Range") == "bytes=0-1")
    }

    @Test("All AVIO request families filter a cross-authority direct target")
    func requestFamiliesFilterCrossAuthorityTarget() {
        let reader = AVIOReader(url: source, extraHeaders: headers)
        let familyRanges: [(String, String?)] = [
            ("probe", "bytes=0-"),
            ("persistent", "bytes=0-33554431"),
            ("chunk", "bytes=4194304-8388607"),
            ("tail", "bytes=-65536"),
            ("detour", "bytes=8388608-12582911"),
            ("streaming", nil),
        ]

        for (_, range) in familyRanges {
            let request = reader.authorizedRequestForTesting(targetURL: cdn, range: range)
            #expect(request.value(forHTTPHeaderField: "Authorization") == nil)
            #expect(request.value(forHTTPHeaderField: "Cookie") == nil)
            #expect(request.value(forHTTPHeaderField: "X-Emby-Future-Token") == nil)
            #expect(request.value(forHTTPHeaderField: "X-MediaBrowser-Custom") == nil)
            #expect(request.value(forHTTPHeaderField: "X-Custom") == nil)
            #expect(request.value(forHTTPHeaderField: "Accept") == "video/*")
            #expect(request.value(forHTTPHeaderField: "Accept-Encoding") == "identity")
            #expect(request.value(forHTTPHeaderField: "User-Agent") == "EmbyHub/1.0")
            #expect(request.value(forHTTPHeaderField: "Range") == range)
        }
    }

    @Test("Cached resolved URL never becomes a new authorization anchor")
    func cachedResolvedURLDoesNotDriftAnchor() {
        let reader = AVIOReader(url: source, extraHeaders: headers)
        reader.cacheResolvedURLForTesting(cdn)
        let cached = reader.currentRequestForTesting(range: "bytes=1024-2047")
        #expect(cached.url == cdn)
        #expect(cached.value(forHTTPHeaderField: "Authorization") == nil)
        #expect(cached.value(forHTTPHeaderField: "X-Custom") == nil)
        #expect(cached.value(forHTTPHeaderField: "User-Agent") == "EmbyHub/1.0")
        #expect(cached.value(forHTTPHeaderField: "Range") == "bytes=1024-2047")
    }

    @Test("Same-authority resolved URL retains full headers")
    func sameAuthorityResolvedURLKeepsAllHeaders() {
        let reader = AVIOReader(url: source, extraHeaders: headers)
        reader.cacheResolvedURLForTesting(sameAuthority)
        let cached = reader.currentRequestForTesting(range: "bytes=2048-")
        #expect(cached.url == sameAuthority)
        #expect(cached.value(forHTTPHeaderField: "Authorization") == "Bearer secret")
        #expect(cached.value(forHTTPHeaderField: "X-Custom") == "custom-secret")
    }

    @Test("生产 AVIO probe/persistent/chunk/tail/detour/streaming 均接入真实策略与 redirect delegate")
    func productionRequestFamiliesAreWiredFailClosed() throws {
        let source = try M35ASourceContract.source("Sources/AetherEngine/Demuxer/AVIOReader.swift")

        let applyHeaders = try M35ASourceContract.body(
            containing: "private func applyExtraHeaders(_ request: inout URLRequest)",
            in: source
        )
        try M35ASourceContract.requireOrdered([
            "RedirectHeaderPolicy.requestByApplyingHeaders(",
            "originalURL: url",
            "extraHeaders: extraHeaders",
        ], in: applyHeaders)

        let rangeProbe = try M35ASourceContract.body(
            containing: "private func rangeProbeFileSize(range: String) -> Int64?",
            in: source
        )
        try M35ASourceContract.requireOrdered([
            "var request = URLRequest(url: url)",
            "request.setValue(range, forHTTPHeaderField: \"Range\")",
            "applyExtraHeaders(&request)",
            "let delegate = ProbeDelegate(",
            "authorizationURL: url",
            "originalRange: request.value(forHTTPHeaderField: \"Range\")",
            "extraHeaders: extraHeaders",
            "let task = Self.probeSession.dataTask(with: request)",
            "task.delegate = delegate",
            "task.resume()",
        ], in: rangeProbe)

        let headProbe = try M35ASourceContract.body(
            containing: "private func headProbeFileSize() -> Int64",
            in: source
        )
        try M35ASourceContract.requireOrdered([
            "var request = URLRequest(url: url)",
            "request.httpMethod = \"HEAD\"",
            "applyExtraHeaders(&request)",
            "try syncRequest(request, budget: chunkRequestTimeout)",
        ], in: headProbe)

        let persistent = try M35ASourceContract.body(
            containing: "private func startPersistentConnection(at offset: Int64, boundedTo: Int64? = nil)",
            in: source
        )
        try M35ASourceContract.requireOrdered([
            "var request = URLRequest(url: requestURL())",
            "request.setValue(",
            "forHTTPHeaderField: \"Range\")",
            "applyExtraHeaders(&request)",
            "let delegate = PersistentReadDelegate(",
            "authorizationURL: url",
            "originalRange: request.value(forHTTPHeaderField: \"Range\")",
            "extraHeaders: extraHeaders",
            "let task = Self.persistentSession.dataTask(with: request)",
            "task.delegate = delegate",
            "task.resume()",
        ], in: persistent)

        let chunk = try M35ASourceContract.body(
            containing: "private func fetchChunkAttempt(from offset: Int64, size: Int, forceSource: Bool) -> Data?",
            in: source
        )
        try M35ASourceContract.requireOrdered([
            "let target = forceSource ? url : requestURL()",
            "var request = URLRequest(url: target)",
            "request.setValue(\"bytes=\\(offset)-\\(rangeEnd)\", forHTTPHeaderField: \"Range\")",
            "applyExtraHeaders(&request)",
            "try syncRequest(request, budget: chunkRequestTimeout)",
        ], in: chunk)

        let detour = try M35ASourceContract.body(
            containing: "private func detourFetchBlock(from offset: Int64, size: Int) -> DetourFetch",
            in: source
        )
        try M35ASourceContract.requireOrdered([
            "var request = URLRequest(url: requestURL())",
            "request.setValue(\"bytes=\\(offset)-\\(rangeEnd)\", forHTTPHeaderField: \"Range\")",
            "applyExtraHeaders(&request)",
            "try syncRequest(request, budget: budget)",
        ], in: detour)

        let sharedChunkTransport = try M35ASourceContract.body(
            containing: "private func syncRequest(_ request: URLRequest, budget: TimeInterval = 35) throws -> (Data, URLResponse)",
            in: source
        )
        try M35ASourceContract.requireOrdered([
            "let delegate = ChunkFetchDelegate(",
            "authorizationURL: url",
            "originalRange: request.value(forHTTPHeaderField: \"Range\")",
            "extraHeaders: extraHeaders",
            "let task = Self.chunkSession.dataTask(with: request)",
            "task.delegate = delegate",
            "task.resume()",
        ], in: sharedChunkTransport)

        let tail = try M35ASourceContract.body(
            containing: "private func startTailPrefetch()",
            in: source
        )
        try M35ASourceContract.requireOrdered([
            "let url = requestURL()",
            "var request = URLRequest(url: url)",
            "request.setValue(\"bytes=-\\(Self.tailPrefetchBytes)\", forHTTPHeaderField: \"Range\")",
            "applyExtraHeaders(&request)",
            "let delegate = TailPrefetchDelegate(",
            "authorizationURL: self.url",
            "originalRange: request.value(forHTTPHeaderField: \"Range\")",
            "extraHeaders: extraHeaders",
            "let task = Self.chunkSession.dataTask(with: request)",
            "task.delegate = delegate",
            "task.resume()",
        ], in: tail)

        let streaming = try M35ASourceContract.body(
            containing: "private func streamDownloadSync()",
            in: source
        )
        try M35ASourceContract.requireOrdered([
            "var request = URLRequest(url: url)",
            "applyExtraHeaders(&request)",
            "let delegate = StreamingDelegate(",
            "authorizationURL: url",
            "originalRange: request.value(forHTTPHeaderField: \"Range\")",
            "extraHeaders: extraHeaders",
            "let streamSession = URLSession(",
            "delegate: delegate",
            "let task = streamSession.dataTask(with: request)",
            "task.resume()",
        ], in: streaming)
    }

    @Test("AVIO 五类真实 URLSession delegate 都通过同一 redirect 清洗函数")
    func allProductionDelegatesUseRedirectPolicy() throws {
        let source = try M35ASourceContract.source("Sources/AetherEngine/Demuxer/AVIOReader.swift")
        for marker in [
            "private final class PersistentReadDelegate",
            "private final class ChunkFetchDelegate",
            "private final class StreamingDelegate",
            "private final class ProbeDelegate",
            "private final class TailPrefetchDelegate",
        ] {
            let body = try M35ASourceContract.body(containing: marker, in: source)
            try M35ASourceContract.requireOrdered([
                "willPerformHTTPRedirection",
                "completionHandler(redirectPreservingHeaders(",
                "authorizationURL: authorizationURL",
                "originalRange: originalRange",
                "extraHeaders: extraHeaders",
            ], in: body)
        }

        let redirect = try M35ASourceContract.body(
            containing: "private func redirectPreservingHeaders(",
            in: source
        )
        try M35ASourceContract.requireOrdered([
            "RedirectHeaderPolicy.redirectRequest(",
            "originalURL: authorizationURL",
            "originalRange: originalRange",
            "extraHeaders: extraHeaders",
        ], in: redirect)
    }
}
