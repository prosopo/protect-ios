// Copyright 2021-2026 Prosopo (UK) Ltd.
// Licensed under the Apache License, Version 2.0

import Foundation

/// What went wrong, as the person reporting it would put it. The same choices
/// the support form on the site's block page offers.
public enum ProsopoSupportProblem: String, Sendable, CaseIterable {
    case blockedCannotAccess = "blocked_cannot_access"
    case challengeNeverPasses = "challenge_never_passes"
    case challengeNotAccessible = "challenge_not_accessible"
    case repeatedChallenges = "repeated_challenges"
    case triedStepsStillBlocked = "tried_steps_still_blocked"
    case cannotChangeNetwork = "cannot_change_network"
    case other
}

/// The outcome of ``ProsopoAttestIOS/submitSupportRequest(block:email:problem:description:)``.
public enum ProsopoSupportResult: Sendable, Equatable {
    /// Protect received it.
    case sent

    /// The site does not take support requests: the support form is turned
    /// off for it.
    case unavailable

    /// It did not reach Protect, or Protect refused it. Safe to offer the
    /// person a retry.
    case failed

    /// Nothing was sent: there was no request id, email or description.
    case nothingToSend

    static func from(status: Int) -> ProsopoSupportResult {
        switch status {
        case 200...299: return .sent
        case 404: return .unavailable
        default: return .failed
        }
    }
}

/// The body the block page's support form posts. There is no site key: Protect
/// works out the site from the host the request reaches.
struct SupportRequestBody: Encodable, Equatable {
    let reference: String?
    let email: String?
    let problem: String?
    let description: String?

    static let path = "/api/protect/support"

    /// Nil when there is nothing to identify or answer: no request id, no
    /// email and no description.
    init?(
        block: ProsopoBlock?,
        email: String?,
        problem: ProsopoSupportProblem?,
        description: String?
    ) {
        reference = block?.requestId
        self.email = Self.nonBlank(email)
        self.problem = problem?.rawValue
        self.description = Self.nonBlank(description)
        if reference == nil && self.email == nil && self.description == nil { return nil }
    }

    private static func nonBlank(_ value: String?) -> String? {
        guard let trimmed = value?.trimmingCharacters(in: .whitespacesAndNewlines),
              !trimmed.isEmpty
        else {
            return nil
        }
        return trimmed
    }

    func urlRequest(serverURL: URL, siteKey: String, sessionCookie: HTTPCookie?) throws -> URLRequest {
        var request = URLRequest(url: serverURL.appendingPathComponent(Self.path))
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue(siteKey, forHTTPHeaderField: "X-Prosopo-Site-Key")
        if let cookie = sessionCookie {
            request.setValue("\(cookie.name)=\(cookie.value)", forHTTPHeaderField: "Cookie")
        }
        request.httpBody = try JSONEncoder().encode(self)
        return request
    }
}
