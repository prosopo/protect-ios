// Copyright 2021-2026 Prosopo (UK) Ltd.
// Licensed under the Apache License, Version 2.0

import DeviceCheck
import Foundation
#if canImport(WebKit)
import WebKit
#endif

/// ProsopoAttestIOS SDK — transparent App Attest integration for iOS apps.
///
/// ## Usage
///
/// Call `configure` once during app launch:
///
/// ```swift
/// ProsopoAttestIOS.configure(siteKey: "your-site-key", serverURL: "https://protect.prosopo.io")
/// ```
///
/// After configuration, all requests made through `URLSession.shared` are
/// automatically protected with App Attest assertions. No other changes
/// are needed in your networking code.
public final class ProsopoAttestIOS: @unchecked Sendable {

    /// Shared singleton instance.
    public static let shared = ProsopoAttestIOS()

    /// Version of this SDK build. Bumped per shipped zip; surfaced in the
    /// configure log line so a customer's logs identify which build is running.
    public static let sdkVersion = "0.3.0"

    // MARK: - Internal state

    private(set) var siteKey: String?
    private(set) var serverURL: URL?
    private(set) var isConfigured = false

    private(set) var networkClient: NetworkClient?
    private(set) var attestManager: AppAttestManager?
    private(set) var challengeManager: ChallengeManager?

    /// The domains to intercept. If empty, all domains are intercepted.
    /// Set via `configure(siteKey:serverURL:protectedDomains:)`.
    private(set) var protectedDomains: [String] = []

    /// Which routes on those domains are worth signing, or nil when the host
    /// app has not opted in and every path is signed as before. See
    /// ``ProtectedRoutes``.
    private(set) var protectedRoutes: ProtectedRoutes?

    /// Holds intercepted requests until the first attestation attempt settles,
    /// so an app that fetches on launch doesn't race its own attestation and
    /// send the opening requests unsigned. See ``ReadinessGate``.
    let attestationReady = ReadinessGate()

    /// Hard cap on how long ``attestationReady`` may hold a request, measured
    /// from `configure()`.
    ///
    /// Its unit is not "attestation timeout" but "how long we are willing to
    /// make the customer's users wait for us", so it is set to what a working
    /// attestation comfortably fits inside rather than to what a struggling one
    /// might eventually need. A warm launch resolves from the Keychain in
    /// milliseconds; a cold one costs a DeviceCheck round trip plus a call to
    /// `/api/ios/attest`. Matches `SESSION_GATE_TIMEOUT_MS` in the web bundle,
    /// which bounds the same risk on the same reasoning.
    static let attestationGateTimeout: TimeInterval = 4

    /// The WebView's `prosopo_session`, attached to signed native requests so
    /// both transports present one session. See ``WebviewSessionJar``.
    let webviewSession = WebviewSessionJar()

    private(set) var blockHandling: ProsopoBlockHandling = .manual
    private(set) var blockPageQuietPeriod: TimeInterval = 0
    let blockPageGate = BlockPageGate()

    private init() {}

    // MARK: - Public API

    /// Configure the SDK and start the attestation flow.
    ///
    /// Call this once, as early as possible (e.g., in `AppDelegate` or `@main App.init`).
    ///
    /// - Parameters:
    ///   - siteKey: Your Prosopo site key
    ///   - serverURL: The Protect server URL (e.g., "https://protect.prosopo.io")
    ///   - protectedDomains: Optional list of domains to protect. If empty, all requests are intercepted.
    /// - Parameter protectedRoutes: opt in to signing only the routes Protect
    ///   actually gates. `nil`, the default, signs every path on
    ///   `protectedDomains`, which is the behaviour every existing integration
    ///   already has. Pass a list — or an empty one — to turn filtering on; the
    ///   SDK then learns the real set from the server and from deferred
    ///   requests, so the list does not have to be right and does not tie the
    ///   routing to app releases. See ``ProtectedRoutes``.
    /// - Parameter blockHandling: what the SDK does when Protect blocks a
    ///   request. `.manual`, the default, leaves it to the app; `.showPage`
    ///   opens the site's block page. See ``ProsopoBlockHandling``.
    /// - Parameter blockPageQuietPeriod: with `.showPage`, how many seconds
    ///   after the block page is closed before another block opens it. `0`, the
    ///   default, opens it on the next block, so a blocked person always sees
    ///   why the app stopped working. Set it when the app polls in the
    ///   background and people should be able to dismiss the page for a while.
    ///   A block that sends `Retry-After` (a rate limit) stays quiet until it
    ///   lifts instead, and ``showBlockedPage(_:)`` ignores it.
    public static func configure(
        siteKey: String,
        serverURL: String,
        protectedDomains: [String] = [],
        protectedRoutes: [String]? = nil,
        blockHandling: ProsopoBlockHandling = .manual,
        blockPageQuietPeriod: TimeInterval = 0
    ) {
        guard let url = URL(string: serverURL) else {
            ProsopoLogger.error("Invalid server URL: \(serverURL)")
            return
        }

        KeychainManager.wipeIfFreshInstall()

        let instance = shared
        instance.siteKey = siteKey
        instance.serverURL = url
        instance.protectedDomains = protectedDomains
        instance.protectedRoutes = protectedRoutes.map { ProtectedRoutes(seed: $0) }
        instance.blockHandling = blockHandling
        instance.blockPageQuietPeriod = max(0, blockPageQuietPeriod)
        instance.isConfigured = true

        let client = NetworkClient(serverURL: url, siteKey: siteKey)
        instance.networkClient = client
        instance.attestManager = AppAttestManager(networkClient: client)
        instance.challengeManager = ChallengeManager(networkClient: client)

        // Register the URL protocol for transparent request interception
        URLProtocol.registerClass(ProsopoURLProtocol.self)

        ProsopoLogger.info("ProsopoAttestIOS \(Self.sdkVersion) configured with siteKey: \(siteKey)")

        #if canImport(WebKit)
        // The default store, because that is where a plain `WKWebView` running
        // protect.js keeps its cookies, and an app does not have to adopt
        // `ProsopoProtectWebview` for its WebView session to be shared.
        Task { @MainActor in
            WebviewSessionObserver.shared.observe(WKWebsiteDataStore.default().httpCookieStore)
        }
        #endif

        // Start attestation in background. Requests are held behind
        // `attestationReady` until this settles, so "non-blocking" now means
        // "does not block `configure`" rather than "the first requests go out
        // unsigned".
        Task {
            defer { instance.attestationReady.open() }
            do {
                try await instance.attestManager?.attestIfNeeded()
            } catch {
                ProsopoLogger.error("Background attestation failed: \(error.localizedDescription)")
            }
        }

        // Backstop for the paths that fail by hanging rather than by throwing,
        // which the `defer` above cannot reach.
        Task {
            try? await Task.sleep(
                nanoseconds: UInt64(Self.attestationGateTimeout * 1_000_000_000)
            )
            if !instance.attestationReady.isReady {
                ProsopoLogger.error(
                    "Attestation did not settle within \(Int(Self.attestationGateTimeout))s — "
                        + "releasing held requests so the app behaves normally"
                )
                instance.attestationReady.open()
            }
        }
    }

    // MARK: - State queries

    /// Whether the device has been successfully attested.
    public var isAttested: Bool {
        if case .attested = attestManager?.state {
            return true
        }
        return false
    }

    /// Whether App Attest is supported on this device.
    public var isSupported: Bool {
        attestManager?.isSupported ?? false
    }

    /// The current attestation state, for debugging.
    public var attestationState: String {
        guard let manager = attestManager else { return "not configured" }
        switch manager.state {
        case .uninitialized: return "uninitialized"
        case .keyGenerated: return "key generated (not yet attested)"
        case .attested: return "attested"
        case .unsupported: return "unsupported device"
        }
    }

    /// Granular phase of the in-progress attestation flow ("fetching challenge",
    /// "attesting key (Apple)", etc.). Useful for on-screen debugging.
    public var attestationPhase: String {
        attestManager?.phase ?? "not configured"
    }

    /// Last error message seen during attestation or assertion, if any.
    public var lastError: String? {
        attestManager?.lastError
    }

    /// Non-nil while App Attest is paused because Apple's DeviceCheck framework
    /// raised an Objective-C exception. Requests pass through unsigned during
    /// the pause — they still succeed, they're just unprotected — and the SDK
    /// probes DeviceCheck again when the backoff window expires. The value is
    /// the exception reason, for bug reports.
    public var deviceCheckFault: String? {
        AppAttestManager.deviceCheckFault
    }

    /// Seconds until the SDK will mint another App Attest key after Apple
    /// reported the last one unusable. Non-zero means the device is unattested
    /// and deliberately waiting rather than stuck.
    public var keyRecoveryBackoff: TimeInterval {
        attestManager?.keyRecoveryBackoff ?? 0
    }

    /// First few characters of the current keyId, for on-screen debugging.
    public var keyIdPreview: String {
        guard let keyId = attestManager?.keyId else { return "<none>" }
        return String(keyId.prefix(12)) + "…"
    }

    #if DEBUG
    /// Test-only: force the next N intercepted requests to fail their
    /// `generateAssertion` call with a synthesised `DCError.invalidKey`.
    /// Used together with concurrent requests to reproduce the assertion-
    /// failure recovery race condition without waiting for it to occur in
    /// the wild. No-op in Release builds.
    public func _debugBurnNextAssertions(count: Int) {
        attestManager?.debugBurnNextAssertions = count
        ProsopoLogger.warning("DEBUG: next \(count) assertions will fail with invalidKey")
    }
    #endif

    /// Force a full re-attestation: wipes the keychain and triggers the flow again.
    /// Call this from a debug UI button when a device gets stuck in a bad state.
    public func forceReset() {
        attestManager?.resetState()
        Task {
            do {
                try await attestManager?.attestIfNeeded()
            } catch {
                ProsopoLogger.error("Forced re-attestation failed: \(error.localizedDescription)")
            }
        }
    }

    // MARK: - Assertion headers (shared by URLProtocol + WebView bridge)

    /// The App Attest assertion header names attached to a protected request.
    /// Exposed so the WebView JS shim and the native protocol stay in lockstep.
    static let keyIdHeader = "X-Prosopo-KeyId"
    static let assertionHeader = "X-Prosopo-Assertion"
    static let clientDataHeader = "X-Prosopo-ClientData"
    static let challengeHeader = "X-Prosopo-Challenge"

    /// Header on a server response carrying the next piggybacked challenge.
    static let nextChallengeHeader = "X-Prosopo-Next-Challenge"

    /// How the edge labels a response it generated itself, and the one value of
    /// that label meaning "deferred, not denied".
    static let statusHeader = "X-Prosopo-Status"
    static let noSessionStatus = "no-session"

    /// Whether `response` is the edge deferring a request for want of a session
    /// rather than refusing the caller.
    ///
    /// Protect default-denies a cookie-less JSON request that carries no
    /// assertion, with a 401 the web bundle answers by creating a session and
    /// replaying. A native caller has no such bundle, so unless this is
    /// recognised the app just sees the call fail — which is how a few
    /// unattested seconds turn into a screen that never loads.
    ///
    /// The 401 is generated at the edge, so the origin never saw the request:
    /// replaying it is safe even when it is not idempotent.
    static func isSessionDeferral(_ response: URLResponse?) -> Bool {
        guard let http = response as? HTTPURLResponse,
              http.statusCode == 401,
              let status = http.value(forHTTPHeaderField: statusHeader)
        else {
            return false
        }
        return status.caseInsensitiveCompare(noSessionStatus) == .orderedSame
    }

    /// Drive attestation because the edge just deferred a request.
    ///
    /// Awaited, unlike the fire-and-forget nudge in `assertionHeaders`: the
    /// caller is deciding whether a replay is worth attempting, and that answer
    /// depends on the attestation having finished.
    func attestForDeferredRequest() async {
        await attestManager?.retryAttestationIfDue()
    }

    /// Mint a fresh set of App Attest assertion headers for a single request.
    ///
    /// This is the one place assertions are generated. Both the native
    /// `ProsopoURLProtocol` and the `ProsopoProtectWebview` bridge call it so the
    /// two transports protect requests identically and recover from a burned key
    /// in exactly the same way.
    ///
    /// Fail-open: returns `nil` when the device is not configured/attested or when
    /// assertion generation fails (after kicking off recovery), so callers forward
    /// the request unmodified rather than blocking the user.
    ///
    /// - Parameters:
    ///   - method: HTTP method of the request being signed (e.g. `"GET"`).
    ///   - path: URL path of the request being signed (e.g. `"/api/foo"`).
    /// - Returns: Header name→value pairs to attach, or `nil` to forward unmodified.
    /// - Parameter forceSign: set on a replay, where the edge has already told
    ///   us the route is protected and the route filter's opinion is stale by
    ///   definition.
    func assertionHeaders(
        method: String,
        path: String,
        forceSign: Bool = false
    ) async -> [String: String]? {
        // Unconfigured is answered without waiting: the gate is only ever opened
        // by `configure`, so waiting on it here would hang every request in an
        // app that never called it.
        guard isConfigured else {
            ProsopoLogger.debug("Not configured, request will be forwarded unmodified")
            return nil
        }

        // Answered before the readiness gate and before the attestation nudge:
        // a route Protect does not gate needs neither, and making it wait on
        // cold-start attestation would hand back the launch latency the filter
        // exists to remove.
        if !forceSign, let routes = protectedRoutes, !routes.shouldSign(path: path) {
            ProsopoLogger.debug("\(path) is not a protected route — forwarding unsigned")
            return nil
        }

        // The cold-start latch. Free once open, which is every call after the
        // first attestation attempt settles.
        await attestationReady.wait()

        guard isAttested,
              let attestManager = attestManager,
              let challengeManager = challengeManager,
              let keyId = attestManager.keyId
        else {
            ProsopoLogger.debug("Not attested yet, request will be forwarded unmodified")
            // Nudge attestation along on the way out. Going unattested is a hole
            // in the protection, so a request arriving while we're in that state
            // is exactly the moment to try again. The call is single-flight and
            // backoff-gated, so it's nearly free on the hot path. Detached from
            // this call so the request forwards without waiting on it.
            if let attestManager = attestManager {
                Task { await attestManager.retryAttestationIfDue() }
            }
            return nil
        }

        // Two attempts, because the cheap failure here is a bad challenge and
        // the cost of being wrong is a request the edge refuses.
        //
        // An attested device that cannot mint an assertion used to fail open
        // immediately: the request went out bare, and a bare request has
        // neither an assertion nor a session cookie, so Protect's cookie-less
        // JSON path default-denies it with a 401 the app cannot recover from.
        // Giving up after one try therefore bought nothing — it converted a
        // recoverable stumble into a user-visible failure. So try again with a
        // freshly fetched challenge first, and only then fall open.
        //
        // The retry bypasses the banked challenge deliberately. A banked
        // challenge that just failed is the likeliest cause: spent by an
        // overlapping request, or expired while the app was backgrounded.
        // Re-reading it would fail identically.
        var lastError: Error?
        for attempt in 0..<2 {
            do {
                let challenge = attempt == 0
                    ? try await challengeManager.takeChallenge(keyId: keyId)
                    : try await challengeManager.fetchFreshChallenge(keyId: keyId)
                let (assertion, clientData) = try await attestManager.generateAssertion(
                    challenge: challenge,
                    method: method,
                    path: path
                )
                if attempt > 0 {
                    ProsopoLogger.info("Assertion succeeded on retry with a fresh challenge")
                }
                return [
                    Self.keyIdHeader: keyId,
                    Self.assertionHeader: assertion.base64EncodedString(),
                    Self.clientDataHeader: clientData.base64EncodedString(),
                    Self.challengeHeader: challenge,
                ]
            } catch {
                lastError = error
                // Apple saying the key is unusable is not a challenge problem,
                // and `handleAssertionFailure` has already started a re-attest.
                // Retrying against the same dead key would burn a challenge and
                // fail the same way, so stop here.
                if isUnusableKey(error) {
                    break
                }
                ProsopoLogger.warning(
                    "Assertion attempt \(attempt + 1) failed: \(error.localizedDescription)"
                )
            }
        }

        if let lastError = lastError {
            ProsopoLogger.error(
                "Assertion generation failed: \(lastError.localizedDescription)"
            )
            handleAssertionFailure(lastError)
        }
        return nil
    }

    /// Has Apple told us this key is dead? Retrying cannot help if so.
    private func isUnusableKey(_ error: Error) -> Bool {
        guard let dcError = error as? DCError else { return false }
        return dcError.code == .invalidKey || dcError.code == .invalidInput
    }

    /// Record that the edge deferred a request to `path`, so the route is
    /// protected after all and later requests to it are signed first time.
    func learnProtectedRoute(path: String) {
        guard let routes = protectedRoutes, routes.learn(path: path) else { return }
        ProsopoLogger.info("Learned protected route \(ProtectedRoutes.learnablePrefix(from: path))")
    }

    /// Merge the server's view of which routes it gates.
    func mergeProtectedRoutes(_ serverPrefixes: [String]) {
        guard let routes = protectedRoutes, routes.merge(serverPrefixes) else { return }
        ProsopoLogger.info("Protected routes updated from server: \(routes.known.joined(separator: ", "))")
    }

    /// The WebView session cookie to send to `url`, if there is one. Also
    /// starts a throttled re-read of the WebView's cookie stores, without
    /// waiting for it.
    func webviewSessionCookie(for url: URL) -> HTTPCookie? {
        #if canImport(WebKit)
        if webviewSession.claimRefresh() {
            Task { @MainActor in WebviewSessionObserver.shared.refreshAll() }
        }
        #endif
        return webviewSession.cookie(for: url)
    }

    /// Opens the block page for `block` when the app chose `.showPage`.
    func onBlocked(_ block: ProsopoBlock) {
        guard blockHandling == .showPage else { return }
        presentBlockPage(for: block, ignoreQuiet: false)
    }

    /// Opens the site's block page for `block` full screen over the app, unless
    /// one is already open. For an app on `.manual` that decides for itself
    /// when to show it.
    public func showBlockedPage(_ block: ProsopoBlock) {
        presentBlockPage(for: block, ignoreQuiet: true)
    }

    /// Sends a support request to Protect, the same one the support form on the
    /// site's block page sends. For an app that shows its own screen when a
    /// request is blocked instead of ``showBlockedPage(_:)``, so a person who
    /// was wrongly blocked can still tell the site.
    ///
    /// Pass the `block` the person hit so the request can be matched to it. At
    /// least one of a request id on `block`, `email` or `description` is
    /// needed; with none of them nothing is sent and the result is
    /// `.nothingToSend`.
    ///
    /// It carries the session protect.js set in the app's WebView, when there
    /// is one, and no cookie otherwise.
    public func submitSupportRequest(
        block: ProsopoBlock?,
        email: String? = nil,
        problem: ProsopoSupportProblem? = nil,
        description: String? = nil
    ) async -> ProsopoSupportResult {
        guard let client = networkClient, let serverURL = serverURL else {
            ProsopoLogger.warning("Cannot send a support request before configure()")
            return .failed
        }
        guard let body = SupportRequestBody(
            block: block,
            email: email,
            problem: problem,
            description: description
        ) else {
            ProsopoLogger.warning("Support request has no request id, email or description; not sent")
            return .nothingToSend
        }
        let cookie = webviewSessionCookie(for: serverURL.appendingPathComponent(SupportRequestBody.path))
        do {
            let status = try await client.submitSupportRequest(body, sessionCookie: cookie)
            let result = ProsopoSupportResult.from(status: status)
            if result != .sent {
                ProsopoLogger.warning("Support request not sent: HTTP \(status)")
            }
            return result
        } catch {
            ProsopoLogger.warning("Support request failed: \(error.localizedDescription)")
            return .failed
        }
    }

    private func presentBlockPage(for block: ProsopoBlock, ignoreQuiet: Bool) {
        guard let pageURL = serverURL.flatMap({ block.pageURL(serverURL: $0) }) else {
            ProsopoLogger.warning("Cannot show the block page before configure()")
            return
        }
        let gate = blockPageGate
        guard gate.tryOpen(
            quietPeriod: blockPageQuietPeriod,
            retryAfter: block.retryAfterSeconds.map(TimeInterval.init),
            ignoreQuiet: ignoreQuiet
        ) else {
            return
        }
        #if canImport(UIKit) && canImport(WebKit)
        let sessionCookie = webviewSessionCookie(for: pageURL)
        Task { @MainActor in
            if !BlockPageViewController.present(pageURL: pageURL, sessionCookie: sessionCookie, gate: gate) {
                ProsopoLogger.warning("No foreground window to show the block page over")
            }
        }
        #endif
    }

    /// Store a challenge piggybacked on a response (from either transport).
    func storeNextChallenge(_ challenge: String) {
        guard let challengeManager = challengeManager else { return }
        Task { await challengeManager.store(challenge: challenge) }
    }

    /// Recovery for a failed assertion: if Apple reports the key as unusable,
    /// wipe local state and re-attest.
    ///
    /// The single-flight guarantee lives on the manager's attestation gate, so a
    /// burst of concurrent failing requests — native or WebView — produces one
    /// reset, not one per request, and repeated failures back off rather than
    /// hammering Apple with fresh keys (which it rejects with DCError 2/3).
    private func handleAssertionFailure(_ error: Error) {
        guard isUnusableKey(error), let attestManager = attestManager else { return }

        ProsopoLogger.warning("Apple reports the key as unusable: \(error.localizedDescription)")
        Task { await attestManager.recoverFromUnusableKey() }
    }

    // MARK: - Internal helpers

    /// Check if a request should be intercepted by the URL protocol.
    func shouldIntercept(_ request: URLRequest) -> Bool {
        guard isConfigured else { return false }
        guard let host = request.url?.host else { return false }

        // Never intercept requests to the Protect server itself (by host AND port)
        if let serverHost = serverURL?.host,
           let serverPort = serverURL?.port,
           host == serverHost,
           request.url?.port == serverPort {
            return false
        }

        // If no protected domains specified, intercept everything
        if protectedDomains.isEmpty {
            return true
        }

        return protectedDomains.contains(host)
    }
}
