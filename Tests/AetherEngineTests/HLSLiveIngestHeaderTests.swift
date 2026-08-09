import XCTest
@testable import AetherEngine

/// AetherEngine#168 follow-up: the engine-side reroute from `nativeRemoteHLS` onto the live-ingest path
/// must not drop `LoadOptions.httpHeaders`. Header-enforcing IPTV origins (Referer / User-Agent /
/// Authorization, see #119) would otherwise 403 the ingest that the AVPlayer bypass reached fine.
/// Pins the request builder every ingest fetch (playlist, segment, AES key) goes through.
final class HLSLiveIngestHeaderTests: XCTestCase {

    func testMakeRequestAppliesConfiguredHeaders() throws {
        let reader = HLSLiveIngestReader(
            playlistURL: URL(string: "https://origin.example/live/master.m3u8")!,
            httpHeaders: [
                "Referer": "https://portal.example/",
                "User-Agent": "SodaliteTV/1.0",
                "Authorization": "Bearer token123",
            ]
        )
        defer { reader.close() }
        let request = reader.makeRequest(URL(string: "https://origin.example/live/seg42.ts")!)
        XCTAssertEqual(request.url?.absoluteString, "https://origin.example/live/seg42.ts")
        XCTAssertEqual(request.value(forHTTPHeaderField: "Referer"), "https://portal.example/")
        XCTAssertEqual(request.value(forHTTPHeaderField: "User-Agent"), "SodaliteTV/1.0")
        XCTAssertEqual(request.value(forHTTPHeaderField: "Authorization"), "Bearer token123")
    }

    func testMakeRequestWithoutHeadersAddsNoFields() throws {
        let reader = HLSLiveIngestReader(playlistURL: URL(string: "https://origin.example/live/master.m3u8")!)
        defer { reader.close() }
        let request = reader.makeRequest(URL(string: "https://origin.example/live/media.m3u8")!)
        XCTAssertTrue(request.allHTTPHeaderFields?.isEmpty ?? true)
    }

    func testCrossAuthorityVariantSegmentKeyAndAudioRequestsKeepOnlySafeHeaders() throws {
        let authorizationURL = URL(string: "https://media.example/live/master.m3u8")!
        let reader = HLSLiveIngestReader(
            playlistURL: authorizationURL,
            httpHeaders: [
                "Authorization": "Bearer secret",
                "Cookie": "sid=secret",
                "X-MediaBrowser-Token": "secret",
                "Accept": "application/vnd.apple.mpegurl",
                "User-Agent": "EmbyHub/1",
            ]
        )
        defer { reader.close() }

        for target in [
            "https://cdn.example/variant.m3u8",
            "https://cdn.example/segment.ts",
            "https://keys.example/key.bin",
            "https://audio.example/rendition.m3u8",
        ] {
            let request = reader.makeRequest(URL(string: target)!)
            XCTAssertNil(request.value(forHTTPHeaderField: "Authorization"))
            XCTAssertNil(request.value(forHTTPHeaderField: "Cookie"))
            XCTAssertNil(request.value(forHTTPHeaderField: "X-MediaBrowser-Token"))
            XCTAssertEqual(
                request.value(forHTTPHeaderField: "Accept"),
                "application/vnd.apple.mpegurl"
            )
            XCTAssertEqual(request.value(forHTTPHeaderField: "User-Agent"), "EmbyHub/1")
        }
    }

    func testCompanionAudioKeepsOriginalMasterAsAuthorizationAnchor() throws {
        let authorizationURL = URL(string: "https://media.example/live/master.m3u8")!
        let reader = HLSLiveIngestReader(
            playlistURL: URL(string: "https://audio.example/rendition.m3u8")!,
            authorizationURL: authorizationURL,
            httpHeaders: [
                "Authorization": "Bearer secret",
                "Range": "bytes=0-1023",
            ],
            role: .companionAudio
        )
        defer { reader.close() }

        let request = reader.makeRequest(URL(string: "https://audio.example/seg.aac")!)
        XCTAssertNil(request.value(forHTTPHeaderField: "Authorization"))
        XCTAssertEqual(request.value(forHTTPHeaderField: "Range"), "bytes=0-1023")
    }

    func testVODRequestsUseOriginalPlaylistAuthorizationAnchor() throws {
        let authorizationURL = URL(string: "https://media.example/vod/master.m3u8")!
        let reader = HLSVODIngestReader(
            playlistURL: authorizationURL,
            httpHeaders: [
                "X-Emby-Token": "secret",
                "Accept-Encoding": "identity",
            ]
        )
        defer { reader.close() }

        let request = reader.makeRequest(URL(string: "https://cdn.example/vod/segment.ts")!)
        XCTAssertNil(request.value(forHTTPHeaderField: "X-Emby-Token"))
        XCTAssertEqual(request.value(forHTTPHeaderField: "Accept-Encoding"), "identity")
    }

    func testHLSRedirectDelegateScrubsProposedRequestAndRestoresRange() throws {
        let delegate = HLSRequestHeaderPolicy.redirectDelegate(
            authorizationURL: URL(string: "https://media.example/live/master.m3u8")!,
            httpHeaders: [
                "Authorization": "Bearer secret",
                "X-Emby-Token": "secret",
                "User-Agent": "EmbyHub/1",
            ]
        )
        var proposed = URLRequest(url: URL(string: "https://cdn.example/live/segment.ts")!)
        proposed.setValue("Bearer carried", forHTTPHeaderField: "Authorization")
        proposed.setValue("sid=carried", forHTTPHeaderField: "Cookie")
        proposed.setValue("leak", forHTTPHeaderField: "X-Arbitrary")

        let request = delegate.requestForRedirect(proposed, originalRange: "bytes=1024-")
        XCTAssertNil(request.value(forHTTPHeaderField: "Authorization"))
        XCTAssertNil(request.value(forHTTPHeaderField: "Cookie"))
        XCTAssertNil(request.value(forHTTPHeaderField: "X-Arbitrary"))
        XCTAssertNil(request.value(forHTTPHeaderField: "X-Emby-Token"))
        XCTAssertEqual(request.value(forHTTPHeaderField: "Range"), "bytes=1024-")
        XCTAssertEqual(request.value(forHTTPHeaderField: "User-Agent"), "EmbyHub/1")
    }

    func testSharedHLSRequestPolicyBuildsAndRedirectsThroughRedirectHeaderPolicy() throws {
        let source = try M35ASourceContract.source(
            "Sources/AetherEngine/IO/HLSIngest/HLSCarriageProbe.swift"
        )
        let policy = try M35ASourceContract.body(
            containing: "enum HLSRequestHeaderPolicy",
            in: source
        )
        try M35ASourceContract.requireOrdered([
            "static func makeRequest(",
            "RedirectHeaderPolicy.requestByApplyingHeaders(",
            "URLRequest(url: url)",
            "originalURL: authorizationURL",
            "extraHeaders: httpHeaders",
            "static func redirectDelegate(",
            "HLSRequestRedirectDelegate(",
            "authorizationURL: authorizationURL",
            "httpHeaders: httpHeaders",
        ], in: policy)

        let delegate = try M35ASourceContract.body(
            containing: "final class HLSRequestRedirectDelegate",
            in: source
        )
        try M35ASourceContract.requireOrdered([
            "let originalRange = task.originalRequest?.value(forHTTPHeaderField: \"Range\")",
            "completionHandler(requestForRedirect(request, originalRange: originalRange))",
        ], in: delegate)
        let redirectBuilder = try M35ASourceContract.body(
            containing: "func requestForRedirect(",
            in: delegate
        )
        try M35ASourceContract.requireOrdered([
            "RedirectHeaderPolicy.redirectRequest(",
            "originalURL: authorizationURL",
            "originalRange: originalRange",
            "extraHeaders: httpHeaders",
        ], in: redirectBuilder)
    }

    func testLivePlaylistVariantSegmentKeyAndCompanionAudioUseProductionTransport() throws {
        let source = try M35ASourceContract.source(
            "Sources/AetherEngine/IO/HLSIngest/HLSLiveIngestReader.swift"
        )

        let transport = try M35ASourceContract.body(
            containing: "private func data(for request: URLRequest) async throws -> (Data, URLResponse)",
            in: source
        )
        try M35ASourceContract.requireOrdered([
            "session.data(",
            "for: request",
            "delegate: HLSRequestHeaderPolicy.redirectDelegate(",
            "authorizationURL: authorizationURL",
            "httpHeaders: httpHeaders",
        ], in: transport)

        let playlistFetch = try M35ASourceContract.body(
            containing: "private func fetchPlaylist(_ url: URL) async throws -> (HLSPlaylist, URL)",
            in: source
        )
        try M35ASourceContract.requireOrdered([
            "data(for: makeRequest(url))",
            "HLSPlaylistParser.parse(text)",
            "response.url ?? url",
        ], in: playlistFetch)

        let resolver = try M35ASourceContract.body(
            containing: "private func resolveMediaPlaylistURL() async throws -> (URL, HLSMediaPlaylist?)",
            in: source
        )
        try M35ASourceContract.requireOrdered([
            "fetchPlaylist(playlistURL)",
            "case .master(let master)",
            "HLSPlaylistParser.resolve(uri: best.uri, against: finalURL)",
            "HLSLiveIngestReader(",
            "playlistURL: audioURL",
            "authorizationURL: authorizationURL",
            "httpHeaders: httpHeaders",
            "role: .companionAudio",
        ], in: resolver)

        let segmentFetch = try M35ASourceContract.body(
            containing: "private func fetchSegment(_ url: URL) async throws -> Data",
            in: source
        )
        try M35ASourceContract.requireOrdered([
            "for attempt in 0..<3",
            "data(for: makeRequest(url))",
        ], in: segmentFetch)

        let decrypt = try M35ASourceContract.body(
            containing: "private func decryptSegment(_ ciphertext: Data, crypt: HLSSegmentCrypt, against base: URL) async throws -> Data",
            in: source
        )
        try M35ASourceContract.requireOrdered([
            "HLSPlaylistParser.resolve(uri: crypt.keyURI, against: base)",
            "fetchKey(keyURL)",
        ], in: decrypt)

        let keyFetch = try M35ASourceContract.body(
            containing: "private func fetchKey(_ url: URL) async throws -> Data",
            in: source
        )
        try M35ASourceContract.requireOrdered([
            "data(for: makeRequest(url))",
            "data.count == kCCKeySizeAES128",
        ], in: keyFetch)
    }

    func testVODPlaylistVariantSegmentAndKeyUseProductionTransport() throws {
        let source = try M35ASourceContract.source(
            "Sources/AetherEngine/IO/HLSIngest/HLSVODIngestReader.swift"
        )

        let transport = try M35ASourceContract.body(
            containing: "private func data(for request: URLRequest) async throws -> (Data, URLResponse)",
            in: source
        )
        try M35ASourceContract.requireOrdered([
            "session.data(",
            "for: request",
            "delegate: HLSRequestHeaderPolicy.redirectDelegate(",
            "authorizationURL: authorizationURL",
            "httpHeaders: httpHeaders",
        ], in: transport)

        let resolver = try M35ASourceContract.body(
            containing: "private func resolveMedia() async throws -> ResolvedMedia",
            in: source
        )
        try M35ASourceContract.requireOrdered([
            "fetchPlaylist(playlistURL)",
            "case .master(let master)",
            "HLSPlaylistParser.resolve(uri: best.uri, against: rootURL)",
            "fetchPlaylist(url)",
        ], in: resolver)

        for marker in [
            "private func fetchPlaylist(_ url: URL) async throws -> (HLSPlaylist, URL)",
            "private func fetch(_ url: URL) async throws -> Data",
        ] {
            let fetch = try M35ASourceContract.body(containing: marker, in: source)
            try M35ASourceContract.requireOrdered([
                "data(for: makeRequest(url))",
            ], in: fetch)
        }

        let segmentBatch = try M35ASourceContract.body(
            containing: "private func ingestSegmentBatch(",
            in: source
        )
        try M35ASourceContract.requireOrdered([
            "HLSPlaylistParser.resolve(uri: segment.uri, against: mediaURL)",
            "self.fetch(item.1)",
            "self.decrypt(bytes, crypt: crypt, baseURL: mediaURL)",
        ], in: segmentBatch)

        let decrypt = try M35ASourceContract.body(
            containing: "private func decrypt(",
            in: source
        )
        try M35ASourceContract.requireOrdered([
            "HLSPlaylistParser.resolve(uri: crypt.keyURI, against: baseURL)",
            "fetch(keyURL)",
        ], in: decrypt)
    }

    func testCarriagePlaylistAndSegmentHeadUseProductionPolicyAndDelegate() throws {
        let source = try M35ASourceContract.source(
            "Sources/AetherEngine/IO/HLSIngest/HLSCarriageProbe.swift"
        )
        let playlist = try M35ASourceContract.body(
            containing: "private static func fetchPlaylist(",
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
        ], in: playlist)

        let resolver = try M35ASourceContract.body(
            containing: "private static func resolveFirstSegment(",
            in: source
        )
        try M35ASourceContract.requireOrdered([
            "fetchPlaylist(",
            "playlistURL",
            "authorizationURL: playlistURL",
            "case .master(let master)",
            "fetchPlaylist(",
            "variantURL",
            "authorizationURL: playlistURL",
        ], in: resolver)

        let segment = try M35ASourceContract.body(
            containing: "static func classifySegmentHead(",
            in: source
        )
        try M35ASourceContract.requireOrdered([
            "let anchor = authorizationURL ?? url",
            "HLSRequestHeaderPolicy.makeRequest(",
            "authorizationURL: anchor",
            "httpHeaders: httpHeaders",
            "request.setValue(\"bytes=0-\\(maximumSegmentHeadBytes - 1)\", forHTTPHeaderField: \"Range\")",
            "session.bytes(",
            "for: request",
            "delegate: HLSRequestHeaderPolicy.redirectDelegate(",
            "authorizationURL: anchor",
            "httpHeaders: httpHeaders",
        ], in: segment)
    }

    func testNativeCarriageHostForwardsHeadersToBothProbeStages() throws {
        let source = try M35ASourceContract.source(
            "Sources/AetherEngine/Native/NativeAVPlayerHost.swift"
        )
        let load = try M35ASourceContract.body(
            containing: "func load(url: URL, startPosition: Double?",
            in: source
        )
        try M35ASourceContract.requireOrdered([
            "AVURLAsset(url: url, options: assetOptions)",
            "if armVideoCarriageWatchdog",
            "startCarriageProbe(asset: asset, url: url, httpHeaders: httpHeaders)",
        ], in: load)

        let probe = try M35ASourceContract.body(
            containing: "private func startCarriageProbe(asset: AVURLAsset, url: URL, httpHeaders: [String: String])",
            in: source
        )
        try M35ASourceContract.requireOrdered([
            "HLSCarriageProbe.classifyFromPlaylists(",
            "playlistURL: url",
            "httpHeaders: httpHeaders",
            "case .needsSegmentHead(let segmentURL)",
            "HLSCarriageProbe.classifyDeferredSegmentHead(",
            "url: segmentURL",
            "authorizationURL: url",
            "httpHeaders: httpHeaders",
        ], in: probe)
    }
}
