// Copyright 2021-2026 Prosopo (UK) Ltd.
// Licensed under the Apache License, Version 2.0

#if canImport(UIKit) && canImport(WebKit)
import UIKit
import WebKit

/// Full screen over the app: one page from the Protect endpoint, with a close
/// button that returns to the app. Links to any other origin open in the
/// browser instead.
@MainActor
final class BlockPageViewController: UIViewController {
    private let pageURL: URL
    private let sessionCookie: HTTPCookie?
    private let gate: BlockPageGate

    init(pageURL: URL, sessionCookie: HTTPCookie?, gate: BlockPageGate) {
        self.pageURL = pageURL
        self.sessionCookie = sessionCookie
        self.gate = gate
        super.init(nibName: nil, bundle: nil)
        modalPresentationStyle = .fullScreen
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) is not supported")
    }

    deinit {
        gate.closed()
    }

    override func viewDidLoad() {
        super.viewDidLoad()
        // Dynamic colours, and the page reads the same light or dark mode through
        // `prefers-color-scheme`: both follow the app's appearance, which a
        // presented controller inherits.
        view.backgroundColor = .systemBackground

        // Non-persistent, so the page's cookies never reach the store the app's
        // own WebViews and the session observer use. The WebView session is
        // copied in so the support form sends it, as it does on Android.
        let configuration = WKWebViewConfiguration()
        configuration.websiteDataStore = .nonPersistent()
        let page = WKWebView(frame: .zero, configuration: configuration)
        page.navigationDelegate = self
        page.uiDelegate = self
        page.translatesAutoresizingMaskIntoConstraints = false
        // Clear until the page paints, so dark mode does not flash white first.
        page.isOpaque = false
        page.backgroundColor = .clear
        view.addSubview(page)

        let close = UIButton(type: .close, primaryAction: UIAction { [weak self] _ in
            self?.dismiss(animated: true)
        })
        close.accessibilityLabel = "Close"
        close.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(close)

        let safeArea = view.safeAreaLayoutGuide
        NSLayoutConstraint.activate([
            page.topAnchor.constraint(equalTo: safeArea.topAnchor),
            page.bottomAnchor.constraint(equalTo: safeArea.bottomAnchor),
            page.leadingAnchor.constraint(equalTo: safeArea.leadingAnchor),
            page.trailingAnchor.constraint(equalTo: safeArea.trailingAnchor),
            close.topAnchor.constraint(equalTo: safeArea.topAnchor, constant: 8),
            close.trailingAnchor.constraint(equalTo: safeArea.trailingAnchor, constant: -8),
        ])

        let request = URLRequest(url: pageURL)
        guard let cookie = sessionCookie else {
            page.load(request)
            return
        }
        configuration.websiteDataStore.httpCookieStore.setCookie(cookie) { [weak page] in
            page?.load(request)
        }
    }

    /// Shows `pageURL` over whatever the app is showing, or returns false when
    /// there is nothing to show it over (no active foreground window).
    static func present(pageURL: URL, sessionCookie: HTTPCookie?, gate: BlockPageGate) -> Bool {
        guard let presenter = topViewController() else { return false }
        presenter.present(
            BlockPageViewController(pageURL: pageURL, sessionCookie: sessionCookie, gate: gate),
            animated: true
        )
        gate.opened()
        return true
    }

    private static func topViewController() -> UIViewController? {
        let window = UIApplication.shared.connectedScenes
            .filter { $0.activationState == .foregroundActive }
            .compactMap { $0 as? UIWindowScene }
            .flatMap(\.windows)
            .first(where: \.isKeyWindow)
        var top = window?.rootViewController
        while let presented = top?.presentedViewController {
            top = presented
        }
        return top
    }

    private func openInBrowser(_ url: URL) {
        UIApplication.shared.open(url) { opened in
            if !opened {
                ProsopoLogger.warning("No app to open a block page link")
            }
        }
    }
}

extension BlockPageViewController: WKNavigationDelegate {
    func webView(
        _ webView: WKWebView,
        decidePolicyFor navigationAction: WKNavigationAction
    ) async -> WKNavigationActionPolicy {
        guard navigationAction.targetFrame?.isMainFrame == true,
              let target = navigationAction.request.url,
              !isSameOrigin(pageURL, target)
        else {
            return .allow
        }
        openInBrowser(target)
        return .cancel
    }

    func webViewWebContentProcessDidTerminate(_ webView: WKWebView) {
        dismiss(animated: true)
    }
}

extension BlockPageViewController: WKUIDelegate {
    /// A link that asks for a new window (`target="_blank"`) opens in the browser.
    func webView(
        _ webView: WKWebView,
        createWebViewWith configuration: WKWebViewConfiguration,
        for navigationAction: WKNavigationAction,
        windowFeatures: WKWindowFeatures
    ) -> WKWebView? {
        if let target = navigationAction.request.url {
            openInBrowser(target)
        }
        return nil
    }
}
#endif
