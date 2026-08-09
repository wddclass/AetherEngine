import Foundation
import XCTest
@testable import AetherEngine

final class EngineLogRedactionTests: XCTestCase {
    func testAbsoluteURLsRetainOnlyOrigin() {
        let cases = [
            (
                "load https://media.example:8096/Videos/42/stream.mkv?api_key=top-secret&PlaySessionId=session#chapter",
                "load https://media.example:8096"
            ),
            (
                "open https://alice:password@media.example/library/item?signature=signed",
                "open https://media.example"
            ),
            (
                "redirect http://first.example/a?token=one to https://second.example:443/b?api_key=two",
                "redirect http://first.example to https://second.example:443"
            ),
            (
                "encoded https%3A%2F%2Fuser%3Apass%40media.example%3A8920%2FItems%2F7%3Fapi_key%3Dencoded-secret",
                "encoded https://media.example:8920"
            ),
        ]

        for (input, expected) in cases {
            let result = EngineLog.sanitizedForPublicLogging(input)
            XCTAssertTrue(result == expected)
        }
    }

    func testSchemeRelativeURLsAndTrailingPunctuation() {
        let cases = [
            ("resolved //cdn.example/path/master.m3u8?token=secret", "resolved //cdn.example"),
            (
                "resolved //alice:password@cdn.example:8443/private/master.m3u8?token=secret#variant",
                "resolved //cdn.example:8443"
            ),
            ("event URI=(https://media.example/live/key.bin?token=secret), next", "event URI=(<redacted>), next"),
            ("quoted 'https://media.example/private/file?api_key=secret';", "quoted 'https://media.example';"),
            ("ipv6 https://[2001:db8::1]:8443/private?q=secret.", "ipv6 https://[2001:db8::1]:8443."),
        ]

        for (input, expected) in cases {
            let result = EngineLog.sanitizedForPublicLogging(input)
            XCTAssertTrue(result == expected)
        }
    }

    func testRequestTargetsAndNamedValuesAreFullyRedacted() {
        let cases = [
            ("GET /Videos/42/stream?api_key=secret HTTP/1.1", "GET <redacted-request-target> HTTP/1.1"),
            ("AVPlayer access uri=/hls/master.m3u8?token=secret", "AVPlayer access uri=<redacted>"),
            ("AVPlayer error url=//cdn.example/key.bin?signature=secret", "AVPlayer error url=<redacted>"),
            (
                "request-target=/Videos/42/stream?api_key=secret&PlaySessionId=session",
                "request-target=<redacted>"
            ),
            ("api_key=secret PlaySessionId=session token=token-value signature=signed", "api_key=<redacted> PlaySessionId=<redacted> token=<redacted> signature=<redacted>"),
        ]

        for (input, expected) in cases {
            let result = EngineLog.sanitizedForPublicLogging(input)
            XCTAssertTrue(result == expected)
        }
    }

    func testNSErrorAndFFmpegEmbeddedURLsAreRedacted() {
        let cases = [
            (
                "Error Domain=NSURLErrorDomain Code=-1001 UserInfo={NSErrorFailingURLStringKey=https://media.example/private/video.mkv?api_key=secret}",
                "Error Domain=NSURLErrorDomain Code=-1001 UserInfo={NSErrorFailingURLStringKey=<redacted>}"
            ),
            (
                "Error Domain=NSURLErrorDomain Code=-1002 UserInfo={NSErrorFailingURLStringKey=/private/video.mkv?api_key=secret&PlaySessionId=session}",
                "Error Domain=NSURLErrorDomain Code=-1002 UserInfo={NSErrorFailingURLStringKey=<redacted>}"
            ),
            (
                "ffmpeg: Unable to open 'https://user:pass@media.example:8443/private/input.ts?token=secret': Invalid data",
                "ffmpeg: Unable to open 'https://media.example:8443': Invalid data"
            ),
        ]

        for (input, expected) in cases {
            let result = EngineLog.sanitizedForPublicLogging(input)
            XCTAssertTrue(result == expected)
        }
    }

    func testSensitiveHeaderLinesAndContainersHideEntireValues() {
        let cases = [
            ("Authorization: Bearer secret-value", "Authorization: <redacted>"),
            ("Proxy-Authorization: Basic proxy-secret", "Proxy-Authorization: <redacted>"),
            ("Cookie: DeviceId=device; AccessToken=secret", "Cookie: <redacted>"),
            ("Set-Cookie: session=secret; Path=/; HttpOnly", "Set-Cookie: <redacted>"),
            ("response Set-Cookie: first=secret, second=also-secret", "response Set-Cookie: <redacted>"),
            ("X-Emby-Authorization: MediaBrowser Client=App, Token=secret", "X-Emby-Authorization: <redacted>"),
            ("x-mediabrowser-token: secret", "x-mediabrowser-token: <redacted>"),
            ("X-Api-Key: top-secret", "X-Api-Key: <redacted>"),
            ("X-Custom-Auth: Bearer custom-secret, scope=all", "X-Custom-Auth: <redacted>"),
            ("Authentication: Basic authentication-secret", "Authentication: <redacted>"),
            ("Auth-Token: token-secret", "Auth-Token: <redacted>"),
            ("WWW-Authenticate: Bearer realm=private", "WWW-Authenticate: <redacted>"),
            ("Authentication-Info: nextnonce=private", "Authentication-Info: <redacted>"),
            ("Proxy-Authentication-Info: nextnonce=private", "Proxy-Authentication-Info: <redacted>"),
            (
                "metadata=[\"X-Future-Credential\": \"private-value\", \"status\": \"ready\"]",
                "metadata=[\"X-Future-Credential\": <redacted>, \"status\": \"ready\"]"
            ),
            (
                "metadata=[\"Authentication\": \"private-value\", \"Auth-Token\": \"token-secret\", \"codec\": \"hevc\"]",
                "metadata=[\"Authentication\": <redacted>, \"Auth-Token\": <redacted>, \"codec\": \"hevc\"]"
            ),
            (
                "metadata={Authentication = Bearer secret; status = ready}",
                "metadata={Authentication = <redacted>; status = ready}"
            ),
            (
                "metadata={\"Auth-Token\"=\"token-secret\"; codec=hevc}",
                "metadata={\"Auth-Token\"=<redacted>; codec=hevc}"
            ),
            (
                "headers=[\"Authorization\": \"Bearer secret\", \"X-Emby-Token\": \"emby-secret\", \"Range\": \"bytes=0-1\"]",
                "headers=<redacted-headers>"
            ),
            (
                "[HLSLocalServer] first request headers fd=7: Host: 127.0.0.1 | Referer: https://private.example/path | X-Custom: private-value",
                "[HLSLocalServer] first request headers fd=7: <redacted-headers>"
            ),
            (
                "httpHeaders={Accept: application/json, X-Unknown-Credential: private-value}",
                "httpHeaders=<redacted-headers>"
            ),
        ]

        for (input, expected) in cases {
            let result = EngineLog.sanitizedForPublicLogging(input)
            XCTAssertTrue(result == expected)
        }
    }

    func testExtendedHLSPlaylistTagsAvoidHeaderFalsePositivesButStillRedactURIs() {
        let ordinaryPlaylistBody = """
        #EXTM3U
        #EXT-X-TARGETDURATION:6
        #EXT-X-MEDIA:TYPE=AUDIO,GROUP-ID="audio",NAME="English",DEFAULT=YES,AUTOSELECT=YES
        #EXT-X-STREAM-INF:BANDWIDTH=1280000,CODECS="avc1.4d401f,mp4a.40.2",AUDIO="audio"
        video/main.m3u8
        """
        let sensitivePlaylistBody = """
        #EXTM3U
        #EXT-X-MEDIA:TYPE=SUBTITLES,GROUP-ID="subs",NAME="Private",URI="subtitles/private.m3u8?Auth-Token=secret"
        #EXT-X-KEY:METHOD=AES-128,URI="https://alice:password@keys.example/private/key.bin?token=secret",IV=0x0123456789ABCDEF
        """
        let expectedSensitivePlaylistBody = """
        #EXTM3U
        #EXT-X-MEDIA:TYPE=SUBTITLES,GROUP-ID="subs",NAME="Private",URI=<redacted>
        #EXT-X-KEY:METHOD=AES-128,URI=<redacted>,IV=0x0123456789ABCDEF
        """

        XCTAssertEqual(EngineLog.sanitizedForPublicLogging(ordinaryPlaylistBody), ordinaryPlaylistBody)
        XCTAssertEqual(
            EngineLog.sanitizedForPublicLogging(sensitivePlaylistBody),
            expectedSensitivePlaylistBody
        )
    }

    func testOrdinaryDiagnosticsRemainUnchanged() {
        let cases = [
            "decoder started codec=hevc profile=Main10",
            "cache file /private/var/tmp/aether/segment-00042.ts is ready",
            "local HLS segment ready index=42 duration=4.000 discontinuity=false",
            "muxer wrote 188 packets to segment-00042.ts",
            "native load headers=3",
            "native load headers=none",
            "decoder: started codec=hevc",
            "X axis: 42, Y axis: 24",
            "retry ratio=1:3 status=waiting",
            "codec-status: ready profile=Main10",
            "authentication state=disabled codec-status=ready",
            "token bucket status=healthy refill=4",
        ]

        for input in cases {
            let result = EngineLog.sanitizedForPublicLogging(input)
            XCTAssertTrue(result == input)
        }
    }

    func testSanitizationIsIdempotent() {
        let once = EngineLog.sanitizedForPublicLogging(
            "Authorization: Bearer secret\nGET /private?api_key=secret HTTP/1.1\nhttps://user:pass@media.example/path?token=secret"
        )
        let twice = EngineLog.sanitizedForPublicLogging(once)

        XCTAssertTrue(twice == once)
    }

    func testHandlerReceivesThePureFunctionResult() {
        let input = "load https://user:pass@media.example/private?api_key=secret"
        let expected = EngineLog.sanitizedForPublicLogging(input)
        var captured: String?
        EngineLog.handler = { captured = $0 }
        defer { EngineLog.handler = nil }

        EngineLog.emit(input, category: .engine)

        XCTAssertTrue(captured == expected)
    }

    func testEmitSourceUsesOneSharedSanitizedLinePerConcreteOverload() throws {
        let repositoryRoot = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
        let sourceURL = repositoryRoot
            .appendingPathComponent("Sources/AetherEngine/Diagnostics/EngineLog.swift")
        let source = try String(contentsOf: sourceURL, encoding: .utf8)

        XCTAssertTrue(source.components(separatedBy: "let sanitizedLine = sanitizedForPublicLogging(line)").count - 1 == 2)
        XCTAssertTrue(source.components(separatedBy: "loggers[category]?.log(\"\\(sanitizedLine, privacy: .public)\")").count - 1 == 2)
        XCTAssertTrue(source.components(separatedBy: "loggers[category]?.debug(\"\\(sanitizedLine, privacy: .public)\")").count - 1 == 1)
        XCTAssertTrue(source.components(separatedBy: "handler?(sanitizedLine)").count - 1 == 2)
        XCTAssertFalse(source.contains("\\(line, privacy: .public)"))
        XCTAssertFalse(source.contains("handler?(line)"))
    }
}
