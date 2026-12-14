// Copyright 2021-2026 Prosopo (UK) Ltd.
// Licensed under the Apache License, Version 2.0

import XCTest
@testable import ProsopoAttestIOS

/// The same cases as the Android SDK's `ProsopoBlockTest`.
final class ProsopoBlockTests: XCTestCase {
    private func block(status: Int = 403, _ headers: [String: String]) -> ProsopoBlock? {
        let response = HTTPURLResponse(
            url: URL(string: "https://www.example.com/api/orders")!,
            statusCode: status,
            httpVersion: "HTTP/1.1",
            headerFields: headers
        )
        return ProsopoBlock.from(response)
    }

    private func sameOrigin(_ base: String, _ target: String) -> Bool {
        guard let baseURL = URL(string: base), let targetURL = URL(string: target) else { return false }
        return isSameOrigin(baseURL, targetURL)
    }

    func testA403WithTheBlockDecisionIsABlockCarryingItsRequestId() {
        let block = block(["X-Prosopo-Decision": "block", "X-Prosopo-Request-Id": "aws_abc"])
        XCTAssertNotNil(block)
        XCTAssertEqual(block?.requestId, "aws_abc")
    }

    func testHeaderNamesAreMatchedWhateverTheirCase() {
        let block = block(["x-prosopo-decision": "block", "x-prosopo-request-id": "cf_ray"])
        XCTAssertEqual(block?.requestId, "cf_ray")
    }

    func testABlockWithoutARequestIdStillCounts() {
        XCTAssertNotNil(block(["X-Prosopo-Decision": "block"]))
        XCTAssertNil(block(["X-Prosopo-Decision": "block"])?.requestId)
        XCTAssertNil(block(["X-Prosopo-Decision": "block", "X-Prosopo-Request-Id": "  "])?.requestId)
    }

    func testARateLimitBlockCarriesItsRetryAfter() {
        XCTAssertEqual(block(["X-Prosopo-Decision": "block", "Retry-After": "1200"])?.retryAfterSeconds, 1200)
    }

    func testABlockWithoutRetryAfterHasNone() {
        XCTAssertNotNil(block(["X-Prosopo-Decision": "block"]))
        XCTAssertNil(block(["X-Prosopo-Decision": "block"])?.retryAfterSeconds)
    }

    func testARetryAfterThatIsNotAUsableDelayIsIgnored() {
        for value in ["0", "-5", "1.5", "soon", "Wed, 21 Oct 2026 07:28:00 GMT", "86401", ""] {
            XCTAssertNil(ProsopoBlock.parseRetryAfter(value), value)
        }
        XCTAssertNil(ProsopoBlock.parseRetryAfter(nil))
        XCTAssertEqual(ProsopoBlock.parseRetryAfter("86400"), 86_400)
        XCTAssertEqual(ProsopoBlock.parseRetryAfter(" 30 "), 30)
    }

    func testA403FromTheAppItselfIsNotAProtectBlock() {
        XCTAssertNil(block([:]))
        XCTAssertNil(block(["X-Prosopo-Decision": "challenge"]))
    }

    func testTheBlockDecisionOnAnotherStatusIsNotABlock() {
        XCTAssertNil(block(status: 200, ["X-Prosopo-Decision": "block"]))
        XCTAssertNil(block(status: 429, ["X-Prosopo-Decision": "block"]))
        XCTAssertNil(block(status: 401, ["X-Prosopo-Decision": "block", "X-Prosopo-Status": "no-session"]))
        XCTAssertNil(ProsopoBlock.from(nil))
    }

    func testThePageURLIsTheProtectEndpointsBlockPageWithTheRequestId() {
        let block = block(["X-Prosopo-Decision": "block", "X-Prosopo-Request-Id": "aws_a+b=="])
        XCTAssertEqual(
            block?.pageURL(serverURL: URL(string: "https://protect.example.com/")!)?.absoluteString,
            "https://protect.example.com/api/protect/blocked?rid=aws_a%2Bb%3D%3D"
        )
    }

    func testThePageURLHasNoRidWhenTheBlockHadNoRequestId() {
        let block = block(["X-Prosopo-Decision": "block"])
        XCTAssertEqual(
            block?.pageURL(serverURL: URL(string: "https://protect.example.com")!)?.absoluteString,
            "https://protect.example.com/api/protect/blocked"
        )
    }

    func testTheRequestIdIsEncodedAsTheAndroidSDKEncodesIt() {
        XCTAssertEqual(ProsopoBlock.formEncode("a b*c.d-e_f/é"), "a+b*c.d-e_f%2F%C3%A9")
    }

    func testOnlyTheBlockPagesOwnOriginStaysInTheWebView() {
        let page = "https://protect.example.com/api/protect/blocked?rid=x"
        XCTAssertTrue(sameOrigin(page, "https://protect.example.com/api/protect/support"))
        XCTAssertTrue(sameOrigin(page, "https://PROTECT.example.com:443/other"))
        XCTAssertFalse(sameOrigin(page, "http://protect.example.com/"))
        XCTAssertFalse(sameOrigin(page, "https://protect.example.com:8443/"))
        XCTAssertFalse(sameOrigin(page, "https://example.com/help"))
        XCTAssertFalse(sameOrigin(page, "https://protect.example.com.evil.test/"))
        XCTAssertFalse(sameOrigin(page, "javascript:alert(1)"))
        XCTAssertFalse(sameOrigin(page, "not a url"))
    }
}

/// The same cases as the Android SDK's `BlockPageGateTest`.
final class BlockPageGateTests: XCTestCase {
    private final class Clock: @unchecked Sendable {
        var now = Date(timeIntervalSince1970: 1)
    }

    private let clock = Clock()
    private lazy var gate = BlockPageGate { [clock] in clock.now }

    func testOnlyOnePageOpensForABurstOfBlocks() {
        XCTAssertTrue(gate.tryOpen(quietPeriod: 60))
        gate.opened()
        XCTAssertFalse(gate.tryOpen(quietPeriod: 60))
        clock.now += 120
        XCTAssertFalse(gate.tryOpen(quietPeriod: 60))
    }

    func testAfterThePageIsClosedItStaysShutForTheQuietPeriod() {
        XCTAssertTrue(gate.tryOpen(quietPeriod: 60))
        gate.opened()
        clock.now += 10
        gate.closed()
        clock.now += 59
        XCTAssertFalse(gate.tryOpen(quietPeriod: 60))
        clock.now += 1
        XCTAssertTrue(gate.tryOpen(quietPeriod: 60))
    }

    func testAPageThatWasNeverPresentedDoesNotHoldTheGateShut() {
        XCTAssertTrue(gate.tryOpen(quietPeriod: 60))
        XCTAssertFalse(gate.tryOpen(quietPeriod: 60))
        clock.now += 60
        XCTAssertTrue(gate.tryOpen(quietPeriod: 60))
    }

    func testAnAppsOwnRequestIgnoresTheQuietPeriodButNotAnOpenPage() {
        XCTAssertTrue(gate.tryOpen(quietPeriod: 60))
        gate.opened()
        XCTAssertFalse(gate.tryOpen(quietPeriod: 60, ignoreQuiet: true))
        gate.closed()
        XCTAssertFalse(gate.tryOpen(quietPeriod: 60))
        XCTAssertTrue(gate.tryOpen(quietPeriod: 60, ignoreQuiet: true))
    }

    func testABlockWithRetryAfterStaysQuietUntilItLiftsHoweverSoonThePageIsClosed() {
        XCTAssertTrue(gate.tryOpen(quietPeriod: 60, retryAfter: 1200))
        gate.opened()
        clock.now += 5
        gate.closed()
        clock.now += 1194
        XCTAssertFalse(gate.tryOpen(quietPeriod: 60))
        clock.now += 1
        XCTAssertTrue(gate.tryOpen(quietPeriod: 60))
    }

    func testAPageLeftOpenPastRetryAfterDoesNotAddTheQuietPeriodOnClose() {
        XCTAssertTrue(gate.tryOpen(quietPeriod: 60, retryAfter: 30))
        gate.opened()
        clock.now += 45
        gate.closed()
        XCTAssertTrue(gate.tryOpen(quietPeriod: 60))
    }

    func testTheNextBlockWithoutRetryAfterGoesBackToTheQuietPeriod() {
        XCTAssertTrue(gate.tryOpen(quietPeriod: 60, retryAfter: 30))
        gate.opened()
        clock.now += 30
        gate.closed()
        XCTAssertTrue(gate.tryOpen(quietPeriod: 60))
        gate.opened()
        clock.now += 5
        gate.closed()
        clock.now += 59
        XCTAssertFalse(gate.tryOpen(quietPeriod: 60))
        clock.now += 1
        XCTAssertTrue(gate.tryOpen(quietPeriod: 60))
    }

    func testWithNoQuietPeriodTheNextBlockAfterACloseOpensThePageAgain() {
        XCTAssertTrue(gate.tryOpen(quietPeriod: 0))
        gate.opened()
        clock.now += 5
        gate.closed()
        XCTAssertTrue(gate.tryOpen(quietPeriod: 0))
    }

    func testBlocksThatArriveWhileThePageIsStillBeingPresentedDoNotOpenASecondOne() {
        XCTAssertTrue(gate.tryOpen(quietPeriod: 0))
        XCTAssertFalse(gate.tryOpen(quietPeriod: 0))
        XCTAssertFalse(gate.tryOpen(quietPeriod: 0, ignoreQuiet: true))
        clock.now += BlockPageGate.openingGrace - 1
        XCTAssertFalse(gate.tryOpen(quietPeriod: 0))
    }

    func testAPageThatWasNeverPresentedIsRetriedAfterTheOpeningGrace() {
        XCTAssertTrue(gate.tryOpen(quietPeriod: 0))
        clock.now += BlockPageGate.openingGrace
        XCTAssertTrue(gate.tryOpen(quietPeriod: 0))
    }
}

#if canImport(UIKit) && canImport(WebKit)
import UIKit
import WebKit

@MainActor
final class BlockPageAppearanceTests: XCTestCase {
    private func loadedPage(style: UIUserInterfaceStyle) -> BlockPageViewController {
        let page = BlockPageViewController(
            pageURL: URL(string: "https://protect.example/api/protect/blocked")!,
            gate: BlockPageGate()
        )
        page.overrideUserInterfaceStyle = style
        page.loadViewIfNeeded()
        return page
    }

    private func resolvedBackground(_ page: BlockPageViewController) -> UIColor? {
        page.view.backgroundColor?.resolvedColor(with: page.traitCollection)
    }

    func testFollowsTheAppsDarkAppearance() {
        let page = loadedPage(style: .dark)
        XCTAssertEqual(
            resolvedBackground(page),
            UIColor.systemBackground.resolvedColor(with: UITraitCollection(userInterfaceStyle: .dark))
        )
    }

    func testFollowsTheAppsLightAppearance() {
        let page = loadedPage(style: .light)
        XCTAssertEqual(
            resolvedBackground(page),
            UIColor.systemBackground.resolvedColor(with: UITraitCollection(userInterfaceStyle: .light))
        )
    }

    func testTheWebViewDoesNotPaintItsOwnBackground() {
        let page = loadedPage(style: .dark)
        let webView = page.view.subviews.compactMap { $0 as? WKWebView }.first
        XCTAssertNotNil(webView)
        XCTAssertEqual(webView?.isOpaque, false)
    }
}
#endif
