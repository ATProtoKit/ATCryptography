//
//  VerificationPolicyTestCase.swift
//  ATCryptography
//
//  Created by Christopher Jr Riley on 2026-12-08.
//

import Testing
@testable import ATCryptography

internal struct VerificationPolicyTestCase: Sendable {

    // The options supplied by the developer.
    internal let options: VerifyOptions?

    // The expected resolved malleability policy.
    internal let allowsMalleability: Bool

    // The expected resolved encoding policy.
    internal let encoding: ECDSASignatureHelpers.VerificationPolicy.Encoding

    internal static let testCases: [VerificationPolicyTestCase] = [
        VerificationPolicyTestCase(
            options: nil,
            allowsMalleability: false,
            encoding: .compact
        ),

        VerificationPolicyTestCase(
            options: VerifyOptions(),
            allowsMalleability: false,
            encoding: .compact
        ),

        VerificationPolicyTestCase(
            options: VerifyOptions(
                areMalleableSignaturesAllowed: nil
            ),
            allowsMalleability: false,
            encoding: .compact
        ),

        VerificationPolicyTestCase(
            options: VerifyOptions(
                areMalleableSignaturesAllowed: true
            ),
            allowsMalleability: true,
            encoding: .compactOrDER
        ),

        VerificationPolicyTestCase(
            options: VerifyOptions(
                areMalleableSignaturesAllowed: false,
                format: .compact
            ),
            allowsMalleability: false,
            encoding: .compact
        ),

        VerificationPolicyTestCase(
            options: VerifyOptions(
                areMalleableSignaturesAllowed: true,
                format: .compact
            ),
            allowsMalleability: true,
            encoding: .compact
        ),

        VerificationPolicyTestCase(
            options: VerifyOptions(
                areMalleableSignaturesAllowed: false,
                format: .der
            ),
            allowsMalleability: false,
            encoding: .der
        ),

        VerificationPolicyTestCase(
            options: VerifyOptions(
                areMalleableSignaturesAllowed: true,
                format: .der
            ),
            allowsMalleability: true,
            encoding: .der
        ),

        VerificationPolicyTestCase(
            options: VerifyOptions(
                areMalleableSignaturesAllowed: nil,
                format: .compact
            ),
            allowsMalleability: false,
            encoding: .compact
        ),

        VerificationPolicyTestCase(
            options: VerifyOptions(
                areMalleableSignaturesAllowed: nil,
                format: .der
            ),
            allowsMalleability: false,
            encoding: .der
        )
    ]
}
