import Foundation

/// Applies caller-supplied headers within the authority of the URL that originally received
/// them. Full headers stay inside the same HTTP authority (host + effective port, allowing only
/// an HTTP -> HTTPS upgrade); every other destination receives the small transport-safe set.
/// This is deliberately an allowlist outside the authority, not an ever-growing credential
/// blacklist: unknown custom headers may carry credentials too.
enum RedirectHeaderPolicy {
    private static let safeTransportHeaders: Set<String> = [
        "accept",
        "accept-encoding",
        "range",
        "user-agent",
    ]

    static func headersToReplay(
        extraHeaders: [String: String],
        originalURL: URL?,
        redirectURL: URL?
    ) -> [String: String] {
        if fullReplayAllowed(from: originalURL, to: redirectURL) {
            return extraHeaders
        }
        return extraHeaders.filter { safeTransportHeaders.contains($0.key.lowercased()) }
    }

    /// Applies caller headers to a newly-created request using the same authority decision as
    /// redirects. This closes the cached-resolved-URL path, where no redirect callback runs.
    static func requestByApplyingHeaders(
        _ request: URLRequest,
        originalURL: URL?,
        extraHeaders: [String: String]
    ) -> URLRequest {
        var updated = request
        let replayable = headersToReplay(
            extraHeaders: extraHeaders,
            originalURL: originalURL,
            redirectURL: request.url
        )
        for (name, value) in replayable {
            updated.setValue(value, forHTTPHeaderField: name)
        }
        return updated
    }

    /// Builds the request actually handed back to URLSession on redirect: re-applies the
    /// original Range (URLSession drops custom headers on cross-host redirect, and
    /// Range-dependent proxies 400 without it), then replays the policy-filtered caller
    /// headers. The proposed request is scrubbed first even for same-authority redirects:
    /// only headers explicitly supplied by the caller may be restored outside the safe set.
    static func redirectRequest(
        _ request: URLRequest,
        originalURL: URL?,
        originalRange: String?,
        extraHeaders: [String: String]
    ) -> URLRequest {
        var updated = request

        // URLSession may carry Authorization/Cookie/custom fields into its proposed request.
        // Remove every non-safe field before restoring the engine-owned Range and applying
        // caller headers through the authority policy below.
        let proposedHeaderNames = updated.allHTTPHeaderFields.map { Array($0.keys) } ?? []
        for name in proposedHeaderNames {
            if !safeTransportHeaders.contains(name.lowercased()) {
                updated.setValue(nil, forHTTPHeaderField: name)
            }
        }
        if let originalRange {
            updated.setValue(originalRange, forHTTPHeaderField: "Range")
        }
        let replayable = headersToReplay(
            extraHeaders: extraHeaders, originalURL: originalURL, redirectURL: request.url)
        for (name, value) in replayable {
            updated.setValue(value, forHTTPHeaderField: name)
        }
        return updated
    }

    /// Same HTTP authority and no TLS downgrade. An HTTP -> HTTPS upgrade is accepted only
    /// when the effective port is unchanged; changing 8096 -> 8920 is a different authority.
    private static func fullReplayAllowed(from original: URL?, to redirect: URL?) -> Bool {
        guard let original, let redirect,
              let fromHost = original.host?.lowercased(),
              let toHost = redirect.host?.lowercased(),
              fromHost == toHost,
              let fromScheme = original.scheme?.lowercased(),
              let toScheme = redirect.scheme?.lowercased(),
              (fromScheme == "http" || fromScheme == "https"),
              (toScheme == "http" || toScheme == "https"),
              let fromPort = effectivePort(original, scheme: fromScheme),
              let toPort = effectivePort(redirect, scheme: toScheme),
              fromPort == toPort
        else { return false }
        return fromScheme == toScheme || (fromScheme == "http" && toScheme == "https")
    }

    private static func effectivePort(_ url: URL, scheme: String) -> Int? {
        let port = url.port ?? (scheme == "https" ? 443 : 80)
        return (1 ... 65_535).contains(port) ? port : nil
    }
}
