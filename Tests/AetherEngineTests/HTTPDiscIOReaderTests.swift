// Remote disc-image IOReader over HTTP byte-range requests (#64 follow-up: network .iso playback).
// Pure helpers are unit-tested directly; read/seek correctness and disc detection over HTTP are
// tested against an in-process mock URLProtocol that serves byte ranges from fixture bytes, so no
// real network or server is involved.
import Foundation
import Testing
@testable import AetherEngine

// Serialized: the tests share MockRangeURLProtocol's static byte store keyed by URL; running them
// in parallel would let one test's fixture bytes answer another's request.
@Suite("HTTPDiscIOReader (#64 remote disc images)", .serialized)
struct HTTPDiscIOReaderTests {

    private let callerHeaders = [
        "Authorization": "Bearer disc-secret",
        "Cookie": "disc-session=secret",
        "X-Emby-Future-Token": "future-secret",
        "X-Custom": "custom-secret",
        "Accept": "application/octet-stream",
        "Accept-Encoding": "identity",
        "User-Agent": "EmbyHub-Disc/1.0",
    ]

    // MARK: - Pure helpers

    @Test("Range header spans the requested half-open window inclusively")
    func rangeHeader() {
        #expect(HTTPDiscIOReader.rangeHeader(offset: 0, length: 1) == "bytes=0-0")
        #expect(HTTPDiscIOReader.rangeHeader(offset: 2048, length: 4096) == "bytes=2048-6143")
    }

    @Test("Content-Range total is parsed; unknown size (*) is nil")
    func contentRange() {
        #expect(HTTPDiscIOReader.parseContentRangeTotal("bytes 0-0/12345") == 12345)
        #expect(HTTPDiscIOReader.parseContentRangeTotal("bytes 2048-6143/34960244736") == 34_960_244_736)
        #expect(HTTPDiscIOReader.parseContentRangeTotal("bytes 0-0/*") == nil)
        #expect(HTTPDiscIOReader.parseContentRangeTotal("garbage") == nil)
    }

    @Test("Disc-image URL detection gates the HTTP disc path")
    func discImageURL() {
        #expect(Demuxer.isDiscImageURL(URL(string: "https://h/movie.iso")!) == true)
        #expect(Demuxer.isDiscImageURL(URL(string: "https://h/MOVIE.ISO")!) == true)
        #expect(Demuxer.isDiscImageURL(URL(string: "https://h/disc.img")!) == true)
        #expect(Demuxer.isDiscImageURL(URL(string: "https://h/video.mp4")!) == false)
        #expect(Demuxer.isDiscImageURL(URL(string: "https://h/stream.m3u8")!) == false)
    }

    @Test("Read-ahead window grows on sequential continuation and resets otherwise")
    func adaptiveWindow() {
        // Sequential continuation (position == lastFetchEnd) doubles, capped at maxChunk.
        #expect(HTTPDiscIOReader.nextChunkSize(position: 4096, lastFetchEnd: 4096, current: 4096,
                                               base: 4096, maxChunk: 32768) == 8192)
        #expect(HTTPDiscIOReader.nextChunkSize(position: 8192, lastFetchEnd: 8192, current: 8192,
                                               base: 4096, maxChunk: 32768) == 16384)
        #expect(HTTPDiscIOReader.nextChunkSize(position: 99999, lastFetchEnd: 99999, current: 32768,
                                               base: 4096, maxChunk: 32768) == 32768)  // capped
        // A non-contiguous read (seek) resets to base.
        #expect(HTTPDiscIOReader.nextChunkSize(position: 200000, lastFetchEnd: 8192, current: 16384,
                                               base: 4096, maxChunk: 32768) == 4096)
        // No prior refill yet -> base.
        #expect(HTTPDiscIOReader.nextChunkSize(position: 0, lastFetchEnd: -1, current: 4096,
                                               base: 4096, maxChunk: 32768) == 4096)
    }

    // MARK: - Read / seek over a mock range server

    private func makeReader(
        _ bytes: [UInt8],
        url: URL = URL(string: "http://disc.test/test.iso")!,
        headers: [String: String] = [:],
        base: Int = 4096,
        maxChunk: Int = 4096,
        failFirst: Int = 0
    ) -> HTTPDiscIOReader? {
        MockRangeURLProtocol.reset()
        MockRangeURLProtocol.bytesByURL[url.absoluteString] = Data(bytes)
        if failFirst > 0 { MockRangeURLProtocol.failFirstForURL[url.absoluteString] = failFirst }
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [MockRangeURLProtocol.self]
        return HTTPDiscIOReader(
            url: url,
            extraHeaders: headers,
            baseChunkSize: base,
            maxChunkSize: maxChunk,
            requestTimeout: 5,
            sessionConfiguration: config
        )
    }

    // MARK: - Header authorization policy

    @Test("Probe and first-hop range requests retain all caller headers")
    func firstHopHeaders() throws {
        let reader = try #require(makeReader([UInt8](0..<200), headers: callerHeaders))
        defer { reader.close() }
        let probe = try #require(MockRangeURLProtocol.recordedRequests.first)
        #expect(probe.value(forHTTPHeaderField: "Range") == "bytes=0-0")
        #expect(probe.value(forHTTPHeaderField: "Authorization") == "Bearer disc-secret")
        #expect(probe.value(forHTTPHeaderField: "Cookie") == "disc-session=secret")
        #expect(probe.value(forHTTPHeaderField: "X-Custom") == "custom-secret")
    }

    @Test("Cross-host and cross-port range targets keep only transport-safe headers")
    func crossScopeDirectRequests() throws {
        let source = URL(string: "https://disc.test:8443/test.iso")!
        let reader = try #require(makeReader([UInt8](0..<200), url: source, headers: callerHeaders))
        defer { reader.close() }

        for target in [
            URL(string: "https://cdn.test:8443/test.iso")!,
            URL(string: "https://disc.test:9443/test.iso")!,
        ] {
            let request = reader.authorizedRangeRequestForTesting(
                targetURL: target,
                offset: 1024,
                length: 2048
            )
            #expect(request.value(forHTTPHeaderField: "Authorization") == nil)
            #expect(request.value(forHTTPHeaderField: "Cookie") == nil)
            #expect(request.value(forHTTPHeaderField: "X-Emby-Future-Token") == nil)
            #expect(request.value(forHTTPHeaderField: "X-Custom") == nil)
            #expect(request.value(forHTTPHeaderField: "Accept") == "application/octet-stream")
            #expect(request.value(forHTTPHeaderField: "Accept-Encoding") == "identity")
            #expect(request.value(forHTTPHeaderField: "User-Agent") == "EmbyHub-Disc/1.0")
            #expect(request.value(forHTTPHeaderField: "Range") == "bytes=1024-3071")
        }
    }

    @Test("Redirects scrub proposed secrets and preserve the task's original Range")
    func redirectSanitization() throws {
        let source = URL(string: "https://disc.test:8443/test.iso")!
        let reader = try #require(makeReader([UInt8](0..<200), url: source, headers: callerHeaders))
        defer { reader.close() }
        var proposed = URLRequest(url: URL(string: "https://cdn.test:8443/object.iso")!)
        proposed.setValue("Bearer carried", forHTTPHeaderField: "Authorization")
        proposed.setValue("carried-session", forHTTPHeaderField: "Cookie")
        proposed.setValue("carried-secret", forHTTPHeaderField: "X-Carried")
        proposed.setValue("bytes=999-", forHTTPHeaderField: "Range")

        let redirected = reader.redirectRequestForTesting(
            proposed,
            originalRange: "bytes=4096-8191"
        )
        #expect(redirected.value(forHTTPHeaderField: "Authorization") == nil)
        #expect(redirected.value(forHTTPHeaderField: "Cookie") == nil)
        #expect(redirected.value(forHTTPHeaderField: "X-Carried") == nil)
        #expect(redirected.value(forHTTPHeaderField: "X-Custom") == nil)
        #expect(redirected.value(forHTTPHeaderField: "User-Agent") == "EmbyHub-Disc/1.0")
        #expect(redirected.value(forHTTPHeaderField: "Range") == "bytes=4096-8191")
    }

    @Test("A redirect chain never promotes an intermediate target to authorization anchor")
    func redirectChainKeepsOriginalAnchor() throws {
        let source = URL(string: "https://disc.test:8443/test.iso")!
        let reader = try #require(makeReader([UInt8](0..<200), url: source, headers: callerHeaders))
        defer { reader.close() }
        let first = reader.redirectRequestForTesting(
            URLRequest(url: URL(string: "https://cdn-one.test:8443/object.iso")!),
            originalRange: "bytes=0-0"
        )
        let second = reader.redirectRequestForTesting(
            URLRequest(url: URL(string: "https://cdn-two.test:8443/object.iso")!),
            originalRange: first.value(forHTTPHeaderField: "Range")
        )
        #expect(first.value(forHTTPHeaderField: "Authorization") == nil)
        #expect(second.value(forHTTPHeaderField: "Authorization") == nil)
        #expect(second.value(forHTTPHeaderField: "X-Custom") == nil)
        #expect(second.value(forHTTPHeaderField: "Range") == "bytes=0-0")
    }

    @Test("AVSEEK_SIZE returns the total size from the range probe")
    func sizeProbe() {
        let r = makeReader([UInt8](0..<200))
        #expect(r != nil)
        #expect(r?.seek(offset: 0, whence: 65536) == 200)  // AVSEEK_SIZE
    }

    @Test("Sequential and random reads return the exact source bytes")
    func reads() throws {
        let src = (0..<10_000).map { UInt8($0 & 0xff) }
        let r = try #require(makeReader(src))
        var out = [UInt8](repeating: 0, count: 6000)
        // sequential read across chunk boundaries (chunkSize 4096)
        let n1 = out.withUnsafeMutableBufferPointer { r.read($0.baseAddress, size: 6000) }
        #expect(n1 > 0)
        #expect(Array(out[0..<Int(n1)]) == Array(src[0..<Int(n1)]))
        // random seek then read
        #expect(r.seek(offset: 8192, whence: SEEK_SET) == 8192)
        var out2 = [UInt8](repeating: 0, count: 100)
        let n2 = out2.withUnsafeMutableBufferPointer { r.read($0.baseAddress, size: 100) }
        #expect(n2 == 100)
        #expect(Array(out2[0..<100]) == Array(src[8192..<8292]))
    }

    @Test("Reading at EOF returns 0; seek past end then read is empty")
    func eof() throws {
        let r = try #require(makeReader([UInt8](repeating: 7, count: 50)))
        #expect(r.seek(offset: 50, whence: SEEK_SET) == 50)
        var out = [UInt8](repeating: 0, count: 16)
        let n = out.withUnsafeMutableBufferPointer { r.read($0.baseAddress, size: 16) }
        #expect(n == 0)
    }

    @Test("A transient request failure is retried")
    func retry() throws {
        let src = (0..<2000).map { UInt8($0 & 0xff) }
        let r = try #require(makeReader(src, headers: callerHeaders))  // probe succeeds cleanly
        defer { r.close() }
        MockRangeURLProtocol.recordedRequests = []
        // Inject one network failure for the first read's range request; the retry must recover it.
        MockRangeURLProtocol.failFirstForURL["http://disc.test/test.iso"] = 1
        var out = [UInt8](repeating: 0, count: 100)
        let n = out.withUnsafeMutableBufferPointer { r.read($0.baseAddress, size: 100) }
        #expect(n == 100)
        #expect(Array(out[0..<100]) == Array(src[0..<100]))
        #expect(MockRangeURLProtocol.recordedRequests.count == 2)
        for request in MockRangeURLProtocol.recordedRequests {
            #expect(request.url == URL(string: "http://disc.test/test.iso")!)
            #expect(request.value(forHTTPHeaderField: "Authorization") == "Bearer disc-secret")
            #expect(request.value(forHTTPHeaderField: "X-Custom") == "custom-secret")
            #expect(request.value(forHTTPHeaderField: "Range") == "bytes=0-1999")
        }
    }

    @Test("Independent readers retain the original URL as their header authorization anchor")
    func independentReaderAnchor() throws {
        let source = URL(string: "http://disc.test/test.iso")!
        let reader = try #require(makeReader([UInt8](0..<200), url: source, headers: callerHeaders))
        defer { reader.close() }
        MockRangeURLProtocol.recordedRequests = []

        let independent = try #require(reader.makeIndependentReader() as? HTTPDiscIOReader)
        defer { independent.close() }
        let probe = try #require(MockRangeURLProtocol.recordedRequests.first)
        #expect(probe.url == source)
        #expect(probe.value(forHTTPHeaderField: "Authorization") == "Bearer disc-secret")
        #expect(probe.value(forHTTPHeaderField: "X-Custom") == "custom-secret")
        #expect(probe.value(forHTTPHeaderField: "Range") == "bytes=0-0")
    }

    @Test("生产 probe/read/retry/independent 请求族接入同一真实 Range 构造器")
    func productionRequestFamiliesAreWiredFailClosed() throws {
        let source = try M35ASourceContract.source(
            "Sources/AetherEngine/IO/HTTPDiscIOReader.swift"
        )

        let builder = try M35ASourceContract.body(
            containing: "private static func rangeRequest(",
            in: source
        )
        try M35ASourceContract.requireOrdered([
            "var request = URLRequest(url: requestURL, timeoutInterval: timeout)",
            "request.httpMethod = \"GET\"",
            "request.setValue(rangeHeader(offset: offset, length: length), forHTTPHeaderField: \"Range\")",
            "RedirectHeaderPolicy.requestByApplyingHeaders(",
            "originalURL: authorizationURL",
            "extraHeaders: extraHeaders",
        ], in: builder)

        let transport = try M35ASourceContract.body(
            containing: "private static func rangeGet(",
            in: source
        )
        try M35ASourceContract.requireOrdered([
            "let req = rangeRequest(",
            "authorizationURL: authorizationURL",
            "requestURL: requestURL",
            "extraHeaders: extraHeaders",
            "let originalRange = req.value(forHTTPHeaderField: \"Range\")",
            "let redirectDelegate = HTTPDiscRedirectDelegate(",
            "authorizationURL: authorizationURL",
            "originalRange: originalRange",
            "extraHeaders: extraHeaders",
            "let task = session.dataTask(with: req)",
            "task.delegate = redirectDelegate",
            "task.resume()",
        ], in: transport)

        let probe = try M35ASourceContract.body(
            containing: "private static func probeSize(url: URL, extraHeaders: [String: String], session: URLSession,",
            in: source
        )
        try M35ASourceContract.requireOrdered([
            "while true",
            "let r = rangeGet(",
            "authorizationURL: url",
            "requestURL: url",
            "extraHeaders: extraHeaders",
            "offset: 0",
            "length: 1",
            "attempt += 1",
            "if attempt > maxRetries",
        ], in: probe)

        let readRetry = try M35ASourceContract.body(
            containing: "private func fetchWithRetry(offset: Int64, length: Int) -> Data?",
            in: source
        )
        try M35ASourceContract.requireOrdered([
            "while true",
            "Self.rangeGet(",
            "authorizationURL: url",
            "requestURL: url",
            "extraHeaders: extraHeaders",
            "offset: offset",
            "length: length",
            "attempt += 1",
            "if attempt > maxRetries",
        ], in: readRetry)

        let independent = try M35ASourceContract.body(
            containing: "func makeIndependentReader() -> IOReader?",
            in: source
        )
        try M35ASourceContract.requireOrdered([
            "HTTPDiscIOReader(url: url, extraHeaders: extraHeaders",
            "maxRetries: maxRetries, requestTimeout: requestTimeout",
            "sessionConfiguration: sessionConfiguration",
        ], in: independent)
    }

    @Test("生产 HTTPDisc redirect delegate 固定原始授权锚点与原始 Range")
    func productionRedirectDelegateIsWiredFailClosed() throws {
        let source = try M35ASourceContract.source(
            "Sources/AetherEngine/IO/HTTPDiscIOReader.swift"
        )
        let delegate = try M35ASourceContract.body(
            containing: "private final class HTTPDiscRedirectDelegate",
            in: source
        )
        try M35ASourceContract.requireOrdered([
            "private let authorizationURL: URL",
            "private let originalRange: String?",
            "private let extraHeaders: [String: String]",
            "willPerformHTTPRedirection",
            "completionHandler(RedirectHeaderPolicy.redirectRequest(",
            "originalURL: authorizationURL",
            "originalRange: originalRange",
            "extraHeaders: extraHeaders",
        ], in: delegate)
    }

    @Test("A server without range support fails init (caller falls back to streaming)")
    func noRangeSupport() {
        let url = URL(string: "http://disc.test/noRange.iso")!
        MockRangeURLProtocol.bytesByURL[url.absoluteString] = Data([1, 2, 3])
        MockRangeURLProtocol.disableRangeFor.insert(url.absoluteString)
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [MockRangeURLProtocol.self]
        #expect(HTTPDiscIOReader(url: url, sessionConfiguration: config) == nil)
        MockRangeURLProtocol.disableRangeFor.remove(url.absoluteString)
    }

    // MARK: - Disc detection over HTTP

    @Test("DiscReader.wrap recognizes an ISO9660 disc read over HTTP")
    func discDetectionOverHTTP() throws {
        let disc = ISO9660Fixture.make(files: [
            .init(name: "VTS_01_1.VOB", length: 2048),
        ])
        let r = try #require(makeReader([UInt8](disc)))
        let wrapped = try DiscReader.wrap(r)
        #expect(wrapped != nil)
    }
}

/// In-process URLProtocol that answers `Range` requests from `bytesByURL`, returning 206 + a
/// `Content-Range` header, so HTTPDiscIOReader can be exercised without a real server.
final class MockRangeURLProtocol: URLProtocol, @unchecked Sendable {
    nonisolated(unsafe) static var bytesByURL: [String: Data] = [:]
    nonisolated(unsafe) static var disableRangeFor: Set<String> = []
    /// Number of leading requests per URL that should fail with a network error (retry testing).
    nonisolated(unsafe) static var failFirstForURL: [String: Int] = [:]
    nonisolated(unsafe) static var recordedRequests: [URLRequest] = []

    static func reset() {
        bytesByURL = [:]
        disableRangeFor = []
        failFirstForURL = [:]
        recordedRequests = []
    }

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func stopLoading() {}

    override func startLoading() {
        Self.recordedRequests.append(request)
        guard let url = request.url, let data = Self.bytesByURL[url.absoluteString] else {
            client?.urlProtocol(self, didFailWithError: URLError(.fileDoesNotExist))
            return
        }
        if let remaining = Self.failFirstForURL[url.absoluteString], remaining > 0 {
            Self.failFirstForURL[url.absoluteString] = remaining - 1
            // A clean 503 (rather than a transport error) completes the task and exercises the
            // reader's non-2xx -> retry path without URLProtocol failure-handling quirks.
            let resp = HTTPURLResponse(url: url, statusCode: 503, httpVersion: "HTTP/1.1",
                                       headerFields: ["Content-Length": "0"])!
            client?.urlProtocol(self, didReceive: resp, cacheStoragePolicy: .notAllowed)
            client?.urlProtocolDidFinishLoading(self)
            return
        }
        let total = data.count
        let rangeOnly = !Self.disableRangeFor.contains(url.absoluteString)
        var lower = 0, upper = total - 1, status = 200
        var headers: [String: String] = ["Content-Type": "application/octet-stream"]
        if rangeOnly, let rv = request.value(forHTTPHeaderField: "Range"),
           rv.hasPrefix("bytes=") {
            let parts = rv.dropFirst(6).split(separator: "-", omittingEmptySubsequences: false)
            lower = Int(parts.first ?? "0") ?? 0
            upper = (parts.count > 1 ? Int(parts[1]) : nil) ?? (total - 1)
            upper = min(upper, total - 1)
            status = 206
            headers["Content-Range"] = "bytes \(lower)-\(upper)/\(total)"
        }
        let slice = (lower <= upper && lower < total) ? data.subdata(in: lower..<(upper + 1)) : Data()
        headers["Content-Length"] = String(slice.count)
        let resp = HTTPURLResponse(url: url, statusCode: status, httpVersion: "HTTP/1.1", headerFields: headers)!
        client?.urlProtocol(self, didReceive: resp, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: slice)
        client?.urlProtocolDidFinishLoading(self)
    }
}
