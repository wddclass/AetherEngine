import Testing
import Foundation
@testable import AetherEngine

/// M3.5a: AVURLAsset 不能逐请求过滤跨 Host HLS 请求，只允许安全传输 Header；
/// 需要凭据的 remote HLS 由受控 ingest 路线处理，不能交给 native asset 自动传播。
///
/// Two seams carry the headers and are locked here:
/// - `NativeAVPlayerHost.assetCreationOptions(httpHeaders:)` builds the AVURLAsset options
///   (`AVURLAssetHTTPHeaderFieldsKey`) AVFoundation applies to playlist + segment requests.
///   The loadRemoteHLS -> host.load wiring itself is AVPlayer-bound and reporter-verified.
/// - `AudioTapHLSFetcher` fetches playlists / segments / AES keys on its own URLSession for the
///   remote-HLS audio tap (#95); without the same headers the tap 403s on the same origins.
@Suite("Remote-HLS HTTP headers (#119)", .serialized)
struct Issue119RemoteHLSHeaderTests {

    // MARK: - AVURLAsset options seam

    @Test("Empty headers keep the default asset options (nil)")
    func emptyHeadersMeanNilOptions() throws {
        #expect(try NativeAVPlayerHost.assetCreationOptions(httpHeaders: [:]) == nil)
    }

    @Test("Only safe transport headers map to AVURLAssetHTTPHeaderFieldsKey")
    func headersLandInAssetOptions() throws {
        let headers = ["Accept": "application/vnd.apple.mpegurl", "User-Agent": "SodaliteTV"]
        let options = try #require(try NativeAVPlayerHost.assetCreationOptions(httpHeaders: headers))
        let field = try #require(options["AVURLAssetHTTPHeaderFieldsKey"] as? [String: String])
        #expect(field == headers)
        #expect(options.count == 1)
    }

    @Test("All safe header names are case-insensitive and preserve the caller dictionary")
    func safeHeaderNamesAreCaseInsensitive() throws {
        let headers = [
            "aCcEpT": "application/vnd.apple.mpegurl",
            "ACCEPT-ENCODING": "gzip, br",
            "rAnGe": "bytes=128-255",
            "uSeR-aGeNt": "EmbyHub/1",
        ]
        let options = try #require(try NativeAVPlayerHost.assetCreationOptions(httpHeaders: headers))
        let field = try #require(options["AVURLAssetHTTPHeaderFieldsKey"] as? [String: String])

        #expect(field == headers)
        #expect(options.count == 1)
    }

    @Test("Credential or custom headers fail closed before AVURLAsset creation")
    func unsafeHeadersFailClosed() {
        for headers in [
            ["Authorization": "Bearer secret"],
            ["Referer": "https://portal.example/"],
        ] {
            do {
                _ = try NativeAVPlayerHost.assetCreationOptions(httpHeaders: headers)
                Issue.record("unsafe headers must fail before AVURLAsset creation")
            } catch AetherEngineError.unsafeNativeHTTPHeaders {
                // 精确错误符合 fail-closed 合同。
            } catch {
                Issue.record("expected AetherEngineError.unsafeNativeHTTPHeaders, got \(type(of: error))")
            }
        }
    }

    @MainActor
    @Test("Explicit nativeRemoteHLS rejects unsafe headers before any network request")
    func explicitNativeRemoteHLSRunsHeaderPreflight() async throws {
        let engine = try AetherEngine()
        let url = URL(string: "http://127.0.0.1:9/live/master.m3u8")!
        #expect(engine.nativeHost == nil)
        #expect(engine.currentAVPlayer == nil)

        do {
            _ = try await engine.load(
                url: url,
                options: LoadOptions(
                    httpHeaders: ["Authorization": "Bearer secret"],
                    nativeRemoteHLS: true
                )
            )
            Issue.record("explicit nativeRemoteHLS must reject unsafe headers during preflight")
        } catch AetherEngineError.unsafeNativeHTTPHeaders {
            // 预检位于任何 probe、AVURLAsset 创建或远程请求之前。
        } catch {
            Issue.record("expected AetherEngineError.unsafeNativeHTTPHeaders, got \(type(of: error))")
        }
        #expect(engine.nativeHost == nil)
        #expect(engine.currentAVPlayer == nil)
    }

    @MainActor
    @Test("AudioAVPlayerHost rejects unsafe headers before creating an AVPlayerItem")
    func audioAVPlayerHostRunsTypedHeaderPreflight() async {
        let host = AudioAVPlayerHost()
        #expect(host.avPlayer.currentItem == nil)

        do {
            try await host.load(
                url: URL(string: "http://127.0.0.1:9/audio.flac")!,
                startPosition: nil,
                httpHeaders: ["Authorization": "Bearer secret"]
            )
            Issue.record("AudioAVPlayerHost must fail closed before AVURLAsset creation")
        } catch AetherEngineError.unsafeNativeHTTPHeaders {
            // 精确 typed error，且下方 currentItem 仍为空，证明未创建 asset/item。
        } catch {
            Issue.record("expected AetherEngineError.unsafeNativeHTTPHeaders, got \(type(of: error))")
        }

        #expect(host.avPlayer.currentItem == nil)
    }

    // MARK: - Audio tap fetcher

    private static func makeFetcher(
        authorizationURL: URL,
        httpHeaders: [String: String]
    ) -> AudioTapHLSFetcher {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [HeaderCaptureURLProtocol.self]
        return AudioTapHLSFetcher(
            session: URLSession(configuration: cfg),
            authorizationURL: authorizationURL,
            httpHeaders: httpHeaders
        )
    }

    @Test("fetchPlaylist sends the configured headers")
    func playlistFetchCarriesHeaders() async throws {
        HeaderCaptureURLProtocol.reset()
        let url = URL(string: "https://origin.test/live/channel.m3u8")!
        HeaderCaptureURLProtocol.bodyByURL[url.absoluteString] = Data("""
        #EXTM3U
        #EXT-X-VERSION:3
        #EXT-X-TARGETDURATION:6
        #EXTINF:6.0,
        seg0.ts
        """.utf8)

        let fetcher = Self.makeFetcher(
            authorizationURL: url,
            httpHeaders: ["Referer": "https://example.org/"]
        )
        _ = try await fetcher.fetchPlaylist(url)

        let seen = try #require(HeaderCaptureURLProtocol.headersByURL[url.absoluteString])
        #expect(seen["Referer"] == "https://example.org/")
    }

    @Test("fetchSegment sends the configured headers")
    func segmentFetchCarriesHeaders() async throws {
        HeaderCaptureURLProtocol.reset()
        let base = URL(string: "https://origin.test/live/channel.m3u8")!
        let url = URL(string: "https://origin.test/live/seg0.ts")!
        HeaderCaptureURLProtocol.bodyByURL[url.absoluteString] = Data([0x47, 0x40, 0x11, 0x10])

        let fetcher = Self.makeFetcher(
            authorizationURL: base,
            httpHeaders: ["Authorization": "Bearer token123"]
        )
        _ = try await fetcher.fetchSegment(url, crypt: nil, base: base)

        let seen = try #require(HeaderCaptureURLProtocol.headersByURL[url.absoluteString])
        #expect(seen["Authorization"] == "Bearer token123")
    }

    @Test("No configured headers means no injected header fields")
    func noHeadersMeansCleanRequest() async throws {
        HeaderCaptureURLProtocol.reset()
        let base = URL(string: "https://origin.test/live/channel.m3u8")!
        let url = URL(string: "https://origin.test/live/seg1.ts")!
        HeaderCaptureURLProtocol.bodyByURL[url.absoluteString] = Data([0x47])

        let fetcher = Self.makeFetcher(authorizationURL: base, httpHeaders: [:])
        _ = try await fetcher.fetchSegment(url, crypt: nil, base: base)

        let seen = HeaderCaptureURLProtocol.headersByURL[url.absoluteString] ?? [:]
        #expect(seen["Referer"] == nil)
        #expect(seen["Authorization"] == nil)
    }

    @Test("Cross-authority AudioTap requests keep only safe transport headers")
    func crossAuthorityTapRequestIsFiltered() async throws {
        HeaderCaptureURLProtocol.reset()
        let authorizationURL = URL(string: "https://media.example/live/master.m3u8")!
        let segmentURL = URL(string: "https://cdn.example/live/seg.ts")!
        HeaderCaptureURLProtocol.bodyByURL[segmentURL.absoluteString] = Data([0x47])

        let fetcher = Self.makeFetcher(
            authorizationURL: authorizationURL,
            httpHeaders: [
                "Authorization": "Bearer secret",
                "Cookie": "sid=secret",
                "X-Emby-Token": "secret",
                "User-Agent": "EmbyHub/1",
            ]
        )
        _ = try await fetcher.fetchSegment(segmentURL, crypt: nil, base: authorizationURL)

        let seen = try #require(HeaderCaptureURLProtocol.headersByURL[segmentURL.absoluteString])
        #expect(seen["Authorization"] == nil)
        #expect(seen["Cookie"] == nil)
        #expect(seen["X-Emby-Token"] == nil)
        #expect(seen["User-Agent"] == "EmbyHub/1")
    }

    @Test("AudioTap playlist/segment/key 真实 fetch 方法均通过统一策略和 redirect delegate")
    func audioTapProductionFetchersAreWiredFailClosed() throws {
        let source = try M35ASourceContract.source(
            "Sources/AetherEngine/Audio/Tap/AudioTapHLSFetcher.swift"
        )
        let transport = try M35ASourceContract.body(
            containing: "private func get(_ url: URL) async throws -> (Data, URLResponse)",
            in: source
        )
        try M35ASourceContract.requireOrdered([
            "HLSRequestHeaderPolicy.makeRequest(",
            "authorizationURL: authorizationURL",
            "httpHeaders: httpHeaders",
            "session.data(",
            "for: request",
            "delegate: HLSRequestHeaderPolicy.redirectDelegate(",
            "authorizationURL: authorizationURL",
            "httpHeaders: httpHeaders",
        ], in: transport)

        let playlist = try M35ASourceContract.body(
            containing: "func fetchPlaylist(_ url: URL) async throws -> (HLSPlaylist, URL)",
            in: source
        )
        try M35ASourceContract.requireOrdered([
            "try await get(url)",
            "HLSPlaylistParser.parse(text)",
        ], in: playlist)

        let segment = try M35ASourceContract.body(
            containing: "func fetchSegment(_ url: URL, crypt: HLSSegmentCrypt?, base: URL) async throws -> Data",
            in: source
        )
        try M35ASourceContract.requireOrdered([
            "try await get(url)",
            "HLSPlaylistParser.resolve(uri: crypt.keyURI, against: base)",
            "fetchKey(keyURL)",
        ], in: segment)

        let key = try M35ASourceContract.body(
            containing: "private func fetchKey(_ url: URL) async throws -> Data",
            in: source
        )
        try M35ASourceContract.requireOrdered([
            "try await get(url)",
            "data.count == 16",
        ], in: key)
    }

    @Test("AudioAVPlayerHost 与 nativeRemoteHLS 的生产调用链在建 asset 前 typed fail-closed")
    func nativeAssetCallChainsAreWiredFailClosed() throws {
        let audioSource = try M35ASourceContract.source(
            "Sources/AetherEngine/Audio/AudioAVPlayerHost.swift"
        )
        let audioLoad = try M35ASourceContract.body(
            containing: "func load(url: URL, startPosition: Double?, httpHeaders: [String: String]) async throws",
            in: audioSource
        )
        try M35ASourceContract.requireOrdered([
            "try NativeAVPlayerHost.assetCreationOptions(httpHeaders: httpHeaders)",
            "teardownObservers()",
            "AVURLAsset(url: url, options: assetOptions)",
            "AVPlayerItem(asset: asset)",
        ], in: audioLoad)

        let engineSource = try M35ASourceContract.source(
            "Sources/AetherEngine/AetherEngine.swift"
        )
        let engineLoad = try M35ASourceContract.body(
            containing: "public func load(\n        source: MediaSource,",
            in: engineSource
        )
        try M35ASourceContract.requireOrdered([
            "if options.nativeRemoteHLS",
            "try NativeAVPlayerHost.assetCreationOptions(httpHeaders: options.httpHeaders)",
            "stopInternal(",
            "if options.nativeRemoteHLS",
            "try await loadRemoteHLS(url: url, options: options",
        ], in: engineLoad)

        let loadingSource = try M35ASourceContract.source(
            "Sources/AetherEngine/AetherEngine+Loading.swift"
        )
        let remoteLoad = try M35ASourceContract.body(
            containing: "func loadRemoteHLS(url: URL, options: LoadOptions, startPosition: Double? = nil) async throws",
            in: loadingSource
        )
        try M35ASourceContract.requireOrdered([
            "let host: NativeAVPlayerHost",
            "self.nativeHost = host",
            "host.load(url: url",
            "httpHeaders: options.httpHeaders",
        ], in: remoteLoad)
    }

    @Test("AE#154 自动 reroute 的实物调用顺序最终进入同一 native preflight")
    func ae154AutomaticRerouteHasFailClosedCallOrderGate() throws {
        let source = try M35ASourceContract.source(
            "Sources/AetherEngine/AetherEngine.swift"
        )
        let load = try M35ASourceContract.body(
            containing: "public func load(\n        source: MediaSource,",
            in: source
        )

        // 首次 probe 已把 HLS 类型化时：先尝试 HEVC-TS ingest；不接管才做 native
        // header 预检，预检成功后才翻转路由并创建 AVPlayer 路线。
        try M35ASourceContract.requireOrdered([
            "if RemoteHLSMediaSelection.shouldReroute(failure: probeFailure",
            "rerouteOntoHEVCMPEGTSIngest(",
            "try NativeAVPlayerHost.assetCreationOptions(httpHeaders: loadedOptions.httpHeaders)",
            "loadedOptions.nativeRemoteHLS = true",
            "try await loadRemoteHLS(url: hlsURL, options: loadedOptions",
        ], in: load)

        // 第二次 open 才识别 HLS 时通过递归 load 重新进入函数入口；入口处的 nativeRemoteHLS
        // 预检位于 stopInternal 之前，由上一测试锁定。这里锁定“翻转 -> 递归入口”的实物顺序。
        try M35ASourceContract.requireOrdered([
            "if RemoteHLSMediaSelection.shouldReroute(failure: error",
            "var rerouted = loadedOptions",
            "rerouted.nativeRemoteHLS = true",
            "try await load(source: .url(hlsURL), startPosition: startPosition, options: rerouted)",
        ], in: load)
    }
}

/// In-process URLProtocol that records each request's headers and answers 200 with canned bytes,
/// so header application can be asserted without a real server (pattern: MockRangeURLProtocol).
final class HeaderCaptureURLProtocol: URLProtocol, @unchecked Sendable {
    nonisolated(unsafe) static var bodyByURL: [String: Data] = [:]
    nonisolated(unsafe) static var headersByURL: [String: [String: String]] = [:]

    static func reset() {
        bodyByURL = [:]; headersByURL = [:]
    }

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func stopLoading() {}

    override func startLoading() {
        guard let url = request.url else {
            client?.urlProtocol(self, didFailWithError: URLError(.badURL))
            return
        }
        Self.headersByURL[url.absoluteString] = request.allHTTPHeaderFields ?? [:]
        guard let data = Self.bodyByURL[url.absoluteString] else {
            client?.urlProtocol(self, didFailWithError: URLError(.fileDoesNotExist))
            return
        }
        let resp = HTTPURLResponse(url: url, statusCode: 200, httpVersion: "HTTP/1.1",
                                   headerFields: ["Content-Length": String(data.count)])!
        client?.urlProtocol(self, didReceive: resp, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: data)
        client?.urlProtocolDidFinishLoading(self)
    }
}
