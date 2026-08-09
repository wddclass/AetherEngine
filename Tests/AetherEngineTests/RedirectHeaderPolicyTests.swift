import Testing
import Foundation
@testable import AetherEngine

/// M3.5a：调用方 Header 的权限只来自最初授权 URL。权限范围外使用四项安全
/// transport Header allowlist，不能依赖凭据名黑名单。
struct RedirectHeaderPolicyTests {

    private func url(_ s: String) -> URL { URL(string: s)! }

    // MARK: Same-origin replay

    @Test("Same scheme/host/port, different path: all headers replayed")
    func samePathChangeKeepsAll() {
        let out = RedirectHeaderPolicy.headersToReplay(
            extraHeaders: ["Authorization": "Bearer abc", "X-Custom": "1"],
            originalURL: url("https://media.example:8920/emby/videos/42/stream.mp4"),
            redirectURL: url("https://media.example:8920/emby/videos/42/alt.mp4"))
        #expect(out["Authorization"] == "Bearer abc")
        #expect(out["X-Custom"] == "1")
    }

    @Test("Implicit and explicit default port are the same origin")
    func defaultPortEquivalence() {
        let out = RedirectHeaderPolicy.headersToReplay(
            extraHeaders: ["Authorization": "Bearer abc"],
            originalURL: url("https://media.example/a.mp4"),
            redirectURL: url("https://media.example:443/b.mp4"))
        #expect(out["Authorization"] == "Bearer abc")
    }

    @Test("Same-host TLS upgrade on the same effective port keeps all headers")
    func tlsUpgradeSamePortKeepsAll() {
        let out = RedirectHeaderPolicy.headersToReplay(
            extraHeaders: ["Authorization": "Bearer abc", "X-Custom": "1"],
            originalURL: url("http://media.example:8443/emby/stream.mp4"),
            redirectURL: url("https://media.example:8443/emby/stream.mp4"))
        #expect(out["Authorization"] == "Bearer abc")
        #expect(out["X-Custom"] == "1")
    }

    // MARK: Cross-origin credential stripping

    @Test("Host change keeps only the four transport-safe headers")
    func crossHostKeepsOnlySafeTransportHeaders() {
        let out = RedirectHeaderPolicy.headersToReplay(
            extraHeaders: [
                "Authorization": "Bearer abc",
                "Accept": "video/*",
                "Accept-Encoding": "identity",
                "Range": "bytes=0-1",
                "User-Agent": "Sodalite/1.0",
                "X-Custom": "1",
                "Referer": "https://portal.example/",
            ],
            originalURL: url("https://media.example/Items/42/stream.mp4"),
            redirectURL: url("https://storage.cdn.example/bucket/42.mp4?sig=xyz"))
        #expect(out["Authorization"] == nil)
        #expect(out["Accept"] == "video/*")
        #expect(out["Accept-Encoding"] == "identity")
        #expect(out["Range"] == "bytes=0-1")
        #expect(out["User-Agent"] == "Sodalite/1.0")
        #expect(out["X-Custom"] == nil)
        #expect(out["Referer"] == nil)
    }

    @Test("All credential header kinds are stripped cross-host")
    func crossHostDropsAllCredentialHeaderKinds() {
        let out = RedirectHeaderPolicy.headersToReplay(
            extraHeaders: [
                "Authorization": "a",
                "Proxy-Authorization": "b",
                "Cookie": "c",
                "X-Emby-Token": "d",
                "X-Emby-Authorization": "e",
                "X-MediaBrowser-Token": "f",
            ],
            originalURL: url("https://media.example/x"),
            redirectURL: url("https://other.example/x"))
        #expect(out.isEmpty)
    }

    @Test("Credential header names match case-insensitively")
    func caseInsensitiveCredentialNames() {
        let out = RedirectHeaderPolicy.headersToReplay(
            extraHeaders: ["authorization": "a", "COOKIE": "c", "x-emby-token": "d"],
            originalURL: url("https://media.example/x"),
            redirectURL: url("https://other.example/x"))
        #expect(out.isEmpty)
    }

    @Test("Same host but TLS downgrade strips credentials")
    func downgradeDropsCredentials() {
        let out = RedirectHeaderPolicy.headersToReplay(
            extraHeaders: ["Authorization": "Bearer abc"],
            originalURL: url("https://media.example/x"),
            redirectURL: url("http://media.example/x"))
        #expect(out["Authorization"] == nil)
    }

    @Test("Same scheme but different port strips credentials")
    func differentPortSameSchemeDrops() {
        let out = RedirectHeaderPolicy.headersToReplay(
            extraHeaders: ["Authorization": "Bearer abc", "User-Agent": "Sodalite"],
            originalURL: url("https://media.example/x"),
            redirectURL: url("https://media.example:8443/x"))
        #expect(out["Authorization"] == nil)
        #expect(out["User-Agent"] == "Sodalite")
    }

    @Test("TLS upgrade with a port change is outside the authorization scope")
    func tlsUpgradePortChangeDropsUnsafeHeaders() {
        let out = RedirectHeaderPolicy.headersToReplay(
            extraHeaders: ["Authorization": "Bearer abc", "User-Agent": "Sodalite"],
            originalURL: url("http://media.example:8096/x"),
            redirectURL: url("https://media.example:8920/x"))
        #expect(out["Authorization"] == nil)
        #expect(out["User-Agent"] == "Sodalite")
    }

    @Test("Host comparison is case-insensitive")
    func hostCaseInsensitive() {
        let out = RedirectHeaderPolicy.headersToReplay(
            extraHeaders: ["Authorization": "Bearer abc"],
            originalURL: url("https://Media.Example/x"),
            redirectURL: url("https://media.example/x"))
        #expect(out["Authorization"] == "Bearer abc")
    }

    @Test("Missing original URL keeps only safe transport headers")
    func nilOriginalKeepsOnlySafeHeaders() {
        let out = RedirectHeaderPolicy.headersToReplay(
            extraHeaders: [
                "Authorization": "Bearer abc",
                "X-Custom": "1",
                "Accept": "video/*",
                "User-Agent": "Sodalite",
            ],
            originalURL: nil,
            redirectURL: url("https://media.example/x"))
        #expect(out["Authorization"] == nil)
        #expect(out["X-Custom"] == nil)
        #expect(out["Accept"] == "video/*")
        #expect(out["User-Agent"] == "Sodalite")
    }

    @Test("Non-HTTP authorization URL keeps only safe transport headers")
    func invalidSchemeKeepsOnlySafeHeaders() {
        let out = RedirectHeaderPolicy.headersToReplay(
            extraHeaders: ["Cookie": "secret", "Accept": "video/*"],
            originalURL: url("file:///tmp/source.mkv"),
            redirectURL: url("https://media.example/x"))
        #expect(out["Cookie"] == nil)
        #expect(out["Accept"] == "video/*")
    }

    @Test("Invalid explicit port keeps only safe transport headers")
    func invalidPortKeepsOnlySafeHeaders() {
        let out = RedirectHeaderPolicy.headersToReplay(
            extraHeaders: ["Authorization": "Bearer abc", "Accept": "video/*"],
            originalURL: url("https://media.example:70000/x"),
            redirectURL: url("https://media.example:70000/y"))
        #expect(out["Authorization"] == nil)
        #expect(out["Accept"] == "video/*")
    }

    @Test("Arbitrary Emby, MediaBrowser and custom X headers are denied cross-scope")
    func arbitraryCustomHeadersDeniedCrossScope() {
        let out = RedirectHeaderPolicy.headersToReplay(
            extraHeaders: [
                "X-Emby-New-Credential": "a",
                "X-MediaBrowser-Future-Token": "b",
                "X-Private-Authorization": "c",
                "USER-AGENT": "Sodalite",
            ],
            originalURL: url("https://media.example/x"),
            redirectURL: url("https://cdn.example/x"))
        #expect(out.count == 1)
        #expect(out["USER-AGENT"] == "Sodalite")
    }

    // MARK: Request-level sanitization

    @Test("Credential carried over by URLSession is removed cross-host")
    func carriedOverCredentialRemovedCrossHost() {
        var carried = URLRequest(url: url("https://storage.cdn.example/o.mp4?sig=x"))
        carried.setValue("Bearer abc", forHTTPHeaderField: "Authorization")
        carried.setValue("session=secret", forHTTPHeaderField: "Cookie")
        carried.setValue("carried", forHTTPHeaderField: "X-Carried-Secret")
        let out = RedirectHeaderPolicy.redirectRequest(
            carried,
            originalURL: url("https://media.example/Items/42/stream.mp4"),
            originalRange: nil,
            extraHeaders: ["Authorization": "Bearer abc"])
        #expect(out.value(forHTTPHeaderField: "Authorization") == nil)
        #expect(out.value(forHTTPHeaderField: "Cookie") == nil)
        #expect(out.value(forHTTPHeaderField: "X-Carried-Secret") == nil)
    }

    @Test("Range from the original request survives a cross-host redirect")
    func rangePreservedCrossHost() {
        let carried = URLRequest(url: url("https://storage.cdn.example/o.mp4?sig=x"))
        let out = RedirectHeaderPolicy.redirectRequest(
            carried,
            originalURL: url("https://media.example/Items/42/stream.mp4"),
            originalRange: "bytes=0-1",
            extraHeaders: ["Authorization": "Bearer abc"])
        #expect(out.value(forHTTPHeaderField: "Range") == "bytes=0-1")
        #expect(out.value(forHTTPHeaderField: "Authorization") == nil)
    }

    @Test("Same-origin redirect request keeps credentials and Range")
    func sameOriginRequestKeepsCredentialsAndRange() {
        var carried = URLRequest(url: url("https://media.example/Items/42/alt.mp4"))
        carried.setValue("must-be-removed", forHTTPHeaderField: "X-URLSession-Carried")
        let out = RedirectHeaderPolicy.redirectRequest(
            carried,
            originalURL: url("https://media.example/Items/42/stream.mp4"),
            originalRange: "bytes=1024-",
            extraHeaders: ["Authorization": "Bearer abc", "X-Custom": "1"])
        #expect(out.value(forHTTPHeaderField: "Authorization") == "Bearer abc")
        #expect(out.value(forHTTPHeaderField: "X-Custom") == "1")
        #expect(out.value(forHTTPHeaderField: "X-URLSession-Carried") == nil)
        #expect(out.value(forHTTPHeaderField: "Range") == "bytes=1024-")
    }

    @Test("Redirect cleaning restores Range before caller headers are applied")
    func redirectCleaningOrder() {
        var carried = URLRequest(url: url("https://cdn.example/o.mp4"))
        carried.setValue("bytes=999-", forHTTPHeaderField: "Range")
        carried.setValue("secret", forHTTPHeaderField: "X-Carried")
        let out = RedirectHeaderPolicy.redirectRequest(
            carried,
            originalURL: url("https://media.example/source.mp4"),
            originalRange: "bytes=100-199",
            extraHeaders: [
                "Range": "bytes=200-299",
                "Authorization": "Bearer abc",
            ])
        #expect(out.value(forHTTPHeaderField: "X-Carried") == nil)
        #expect(out.value(forHTTPHeaderField: "Authorization") == nil)
        // Caller Header 最后应用，因此安全的 caller Range 是最终值。
        #expect(out.value(forHTTPHeaderField: "Range") == "bytes=200-299")
    }

    @Test("Second redirect remains anchored to the first authorization URL")
    func secondRedirectUsesImmutableAnchor() {
        let headers = ["Authorization": "Bearer abc", "User-Agent": "Sodalite"]
        let first = RedirectHeaderPolicy.redirectRequest(
            URLRequest(url: url("https://cdn-one.example/o.mp4")),
            originalURL: url("https://media.example/source.mp4"),
            originalRange: "bytes=0-1",
            extraHeaders: headers)
        let second = RedirectHeaderPolicy.redirectRequest(
            URLRequest(url: url("https://cdn-two.example/o.mp4")),
            originalURL: url("https://media.example/source.mp4"),
            originalRange: first.value(forHTTPHeaderField: "Range"),
            extraHeaders: headers)
        #expect(second.value(forHTTPHeaderField: "Authorization") == nil)
        #expect(second.value(forHTTPHeaderField: "User-Agent") == "Sodalite")
        #expect(second.value(forHTTPHeaderField: "Range") == "bytes=0-1")
    }
}
