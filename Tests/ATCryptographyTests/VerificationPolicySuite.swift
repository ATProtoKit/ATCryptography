//
//  VerificationPolicySuite.swift
//  ATCryptography
//
//  Created by Christopher Jr Riley on 2026-12-08.
//

import Testing
@testable import ATCryptography

@Suite
struct VerificationPolicySuite {

    @Test(arguments: VerificationPolicyTestCase.testCases)
    func `Resolves signature verification policies`(testCase: VerificationPolicyTestCase) {
        let policy = ECDSASignatureHelpers.VerificationPolicy(options: testCase.options)
        #expect(policy.allowsMalleableSignatures == testCase.allowsMalleability)
        #expect(policy.encoding == testCase.encoding)
    }
}
