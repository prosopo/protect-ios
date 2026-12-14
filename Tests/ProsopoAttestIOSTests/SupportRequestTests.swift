// Copyright 2021-2026 Prosopo (UK) Ltd.
// Licensed under the Apache License, Version 2.0

import XCTest
@testable import ProsopoAttestIOS

/// The same cases as the Android SDK's `SupportRequestTest`.
final class SupportRequestTests: XCTestCase {
    private let serverURL = URL(string: "https://protect.example.com")!
    private let block = ProsopoBlock(requestId: "aws_abc", retryAfterSeconds: nil)

    private func json(_ request: URLRequest) throws -> [String: String] {
        let object = try JSONSerialization.jsonObject(with: XCTUnwrap(request.httpBody))
        return try XCTUnwrap(object as? [String: String])
    }

    private func request(
        block: ProsopoBlock?,
        email: String? = nil,
        problem: ProsopoSupportProblem? = nil,
        description: String? = nil,
        cookie: HTTPCookie? = nil
    ) throws -> URLRequest {
        let body = try XCTUnwrap(
            SupportRequestBody(block: block, email: email, problem: problem, description: description)
        )
        return try body.urlRequest(serverURL: serverURL, siteKey: "sk_test", sessionCookie: cookie)
    }

    func testItPostsToTheSupportRouteOnTheProtectEndpoint() throws {
        let request = try request(block: block)
        XCTAssertEqual(request.httpMethod, "POST")
        XCTAssertEqual(request.url?.absoluteString, "https://protect.example.com/api/protect/support")
        XCTAssertEqual(request.value(forHTTPHeaderField: "Content-Type"), "application/json")
        XCTAssertEqual(request.value(forHTTPHeaderField: "X-Prosopo-Site-Key"), "sk_test")
    }

    func testItCarriesTheWebviewSessionCookie() throws {
        let cookie = try XCTUnwrap(HTTPCookie(properties: [
            .name: "prosopo_session",
            .value: "jti-1|a.b.c",
            .domain: "protect.example.com",
            .path: "/",
        ]))
        let request = try request(block: block, cookie: cookie)
        XCTAssertEqual(request.value(forHTTPHeaderField: "Cookie"), "prosopo_session=jti-1|a.b.c")
    }

    func testNoSessionMeansNoCookieHeader() throws {
        XCTAssertNil(try request(block: block).value(forHTTPHeaderField: "Cookie"))
    }

    func testTheBodyUsesTheSupportFormsFieldNames() throws {
        let body = try json(request(
            block: block,
            email: " someone@example.com ",
            problem: .repeatedChallenges,
            description: "I keep getting puzzles"
        ))
        XCTAssertEqual(body, [
            "reference": "aws_abc",
            "email": "someone@example.com",
            "problem": "repeated_challenges",
            "description": "I keep getting puzzles",
        ])
    }

    func testBlankAndAbsentFieldsAreLeftOut() throws {
        XCTAssertEqual(try json(request(block: block, email: "  ", description: "")), ["reference": "aws_abc"])
    }

    func testABlockWithoutARequestIdStillSendsWhatThePersonTyped() throws {
        let noId = ProsopoBlock(requestId: nil, retryAfterSeconds: nil)
        XCTAssertEqual(try json(request(block: noId, email: "a@b.co")), ["email": "a@b.co"])
    }

    func testARequestWithNothingToIdentifyOrAnswerIsNotBuilt() {
        let noId = ProsopoBlock(requestId: nil, retryAfterSeconds: nil)
        XCTAssertNil(SupportRequestBody(block: noId, email: " ", problem: .other, description: nil))
        XCTAssertNil(SupportRequestBody(block: nil, email: nil, problem: nil, description: nil))
    }

    private func browserSession(domain: String) throws -> HTTPCookie {
        try XCTUnwrap(HTTPCookie(properties: [
            .name: WebviewSessionJar.cookieName,
            .value: "web-jti|w.w.w",
            .domain: domain,
            .path: "/",
        ]))
    }

    func testTheSessionProtectJsSetIsFoundForTheSupportFormAndTheBlockPage() throws {
        let jar = WebviewSessionJar()
        jar.replace([try browserSession(domain: ".example.com")], from: ObjectIdentifier(NSObject()))
        for path in [SupportRequestBody.path, ProsopoBlock.blockedPagePath] {
            XCTAssertEqual(jar.cookie(for: serverURL.appendingPathComponent(path))?.value, "web-jti|w.w.w", path)
        }
    }

    func testWithNoWebviewSessionNoCookieIsSent() throws {
        let jar = WebviewSessionJar()
        XCTAssertNil(jar.cookie(for: serverURL.appendingPathComponent(SupportRequestBody.path)))
        jar.replace([try browserSession(domain: "other.test")], from: ObjectIdentifier(NSObject()))
        XCTAssertNil(jar.cookie(for: serverURL.appendingPathComponent(SupportRequestBody.path)))
    }

    func testResponsesMapToResults() {
        XCTAssertEqual(ProsopoSupportResult.from(status: 200), .sent)
        XCTAssertEqual(ProsopoSupportResult.from(status: 404), .unavailable)
        for status in [400, 413, 500, 502, 503] {
            XCTAssertEqual(ProsopoSupportResult.from(status: status), .failed, "\(status)")
        }
    }

    func testTheProblemValuesAreTheOnesBumblebeeAccepts() throws {
        let repoRoot = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
        let supportRoute = repoRoot.appendingPathComponent("crates/bumblebee/src/http/routes/support.rs")
        // The public protect-ios mirror ships the SDK without the server source.
        try XCTSkipUnless(FileManager.default.fileExists(atPath: supportRoute.path), "server source not present")
        let source = try String(contentsOf: supportRoute, encoding: .utf8)
        let start = try XCTUnwrap(source.range(of: "const PROBLEM_KINDS: &[&str] = &["))
        let end = try XCTUnwrap(source.range(of: "];", range: start.upperBound..<source.endIndex))
        let list = source[start.upperBound..<end.lowerBound]
        let accepted = Set(list.split(separator: "\"").enumerated().filter { $0.offset % 2 == 1 }.map { String($0.element) })
        XCTAssertEqual(accepted, Set(ProsopoSupportProblem.allCases.map(\.rawValue)))
    }
}
