// Copyright 2021-2026 Prosopo (UK) Ltd.
// Licensed under the Apache License, Version 2.0

import Foundation

/// What the SDK does when Protect blocks a request.
public enum ProsopoBlockHandling: Sendable {
    /// The blocked response reaches the app unchanged and the app decides what
    /// to show.
    case manual

    /// The SDK also opens the site's branded block page, with its support form,
    /// full screen over the app with a close button. The blocked response still
    /// reaches the app. The page is light or dark to match the app's appearance
    /// (`overrideUserInterfaceStyle` included); its colours and fonts come from
    /// the site's branding.
    case showPage
}

/// A request Protect blocked: HTTP 403 with `X-Prosopo-Decision: block`, the
/// same on every surface (web page, web fetch, app). The body is the one a
/// blocked web fetch gets:
/// `{"error":"Access denied","request_id":…,"interstitial_branding":…}`.
public struct ProsopoBlock: Sendable, Equatable {
    /// The `X-Prosopo-Request-Id` of the blocked request, which the block page
    /// shows and sends with a support request, or nil when the response had none.
    public let requestId: String?

    /// From `Retry-After`, sent on a block that lifts by itself (a rate limit):
    /// how many seconds until requests work again. Nil when the block does not say.
    public let retryAfterSeconds: Int?

    static let blockedPagePath = "/api/protect/blocked"

    /// A day: longer than any rate-limit window a site can set, so anything past
    /// it is junk.
    static let maxRetryAfterSeconds = 86_400

    /// The block `response` carries, or nil when it is not a Protect block.
    public static func from(_ response: URLResponse?) -> ProsopoBlock? {
        guard let http = response as? HTTPURLResponse else { return nil }
        return from(status: http.statusCode) { http.value(forHTTPHeaderField: $0) }
    }

    /// - Parameters:
    ///   - status: The HTTP status code.
    ///   - header: Looks up a response header by name, case-insensitively.
    static func from(status: Int, header: (String) -> String?) -> ProsopoBlock? {
        guard status == 403, header("X-Prosopo-Decision") == "block" else { return nil }
        let requestId = header("X-Prosopo-Request-Id")
        let isBlank = requestId?.trimmingCharacters(in: .whitespaces).isEmpty ?? true
        return ProsopoBlock(
            requestId: isBlank ? nil : requestId,
            retryAfterSeconds: parseRetryAfter(header("Retry-After"))
        )
    }

    /// Only the delta-seconds form: the edge never sends an HTTP date.
    static func parseRetryAfter(_ value: String?) -> Int? {
        guard let seconds = value.flatMap({ Int($0.trimmingCharacters(in: .whitespaces)) }),
              (1...maxRetryAfterSeconds).contains(seconds)
        else {
            return nil
        }
        return seconds
    }

    /// The site's hosted block page for this block, on the Protect endpoint
    /// `serverURL`.
    func pageURL(serverURL: URL) -> URL? {
        var base = serverURL.absoluteString
        while base.hasSuffix("/") { base.removeLast() }
        base += Self.blockedPagePath
        guard let requestId = requestId else { return URL(string: base) }
        return URL(string: "\(base)?rid=\(Self.formEncode(requestId))")
    }

    /// The encoding the Android SDK's `URLEncoder` applies, so both send the
    /// same `rid`.
    static func formEncode(_ value: String) -> String {
        var unreserved = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-*_")
        unreserved.insert(" ")
        return (value.addingPercentEncoding(withAllowedCharacters: unreserved) ?? "")
            .replacingOccurrences(of: " ", with: "+")
    }
}

/// Keeps ``ProsopoBlockHandling/showPage`` to one block page at a time, so a
/// burst of blocked requests does not stack pages over the app, and optionally
/// quiet for a while after the person closes it.
///
/// A block that says when it lifts (``ProsopoBlock/retryAfterSeconds``) stays
/// quiet until then, however soon the page is closed, so one rate limit opens
/// one page.
final class BlockPageGate: @unchecked Sendable {
    /// Longer than a page takes to appear, short enough that a page that never
    /// did is retried.
    static let openingGrace: TimeInterval = 10

    private let clock: () -> Date
    private let lock = NSLock()
    private var isOpen = false
    private var openingUntil = Date.distantPast
    private var quietUntil = Date.distantPast
    private var quietPeriod: TimeInterval = 0
    private var liftsAt: Date?

    init(clock: @escaping () -> Date = Date.init) {
        self.clock = clock
    }

    /// Whether a page may open now. If so, no other page opens for
    /// ``openingGrace`` or until this one is closed, so blocks that arrive while
    /// the page is still being presented do not open a second one, and a page
    /// that could never be presented (an app in the background) does not hold
    /// the gate shut for good. The quiet period also starts now.
    ///
    /// - Parameter retryAfter: When the block lifts, from `Retry-After`;
    ///   replaces `quietPeriod` when set.
    func tryOpen(
        quietPeriod: TimeInterval,
        retryAfter: TimeInterval? = nil,
        ignoreQuiet: Bool = false
    ) -> Bool {
        lock.withLock {
            let now = clock()
            if isOpen || now < openingUntil || (!ignoreQuiet && now < quietUntil) { return false }
            openingUntil = now.addingTimeInterval(Self.openingGrace)
            self.quietPeriod = quietPeriod
            liftsAt = retryAfter.map { now.addingTimeInterval($0) }
            quietUntil = liftsAt ?? now.addingTimeInterval(quietPeriod)
            return true
        }
    }

    func opened() {
        lock.withLock {
            isOpen = true
            openingUntil = .distantPast
        }
    }

    func closed() {
        lock.withLock {
            isOpen = false
            quietUntil = liftsAt ?? clock().addingTimeInterval(quietPeriod)
        }
    }
}

/// Whether `target` is on the same scheme, host and port as `base`.
func isSameOrigin(_ base: URL, _ target: URL) -> Bool {
    guard let baseScheme = base.scheme?.lowercased(),
          let targetScheme = target.scheme?.lowercased(),
          let baseHost = base.host?.lowercased(),
          let targetHost = target.host?.lowercased()
    else {
        return false
    }
    return baseScheme == targetScheme
        && baseHost == targetHost
        && effectivePort(base, scheme: baseScheme) == effectivePort(target, scheme: targetScheme)
}

private func effectivePort(_ url: URL, scheme: String) -> Int? {
    if let port = url.port { return port }
    switch scheme {
    case "https": return 443
    case "http": return 80
    default: return nil
    }
}
