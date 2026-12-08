//
//  SgnatureSuite.swift
//  ATCryptography
//
//  Created by Christopher Jr Riley on 2025-03-14.
//

import Foundation
import Testing
@testable import ATCryptography

@Suite
struct `Signatures` {

    @Test(arguments: SignatureHelpers.TestVectorEnum.signatureVectors)
    func `Verifies k256 and p256 signature vectors`(signatureVector: SignatureHelpers.TestVector) async throws {
        let message = try SignatureHelpers.decodeBase64Fixture(signatureVector.base64Message)
        let signature = try SignatureHelpers.decodeBase64Fixture(signatureVector.base64Signature)
        let options = VerifyOptions(areMalleableSignaturesAllowed: false)

        do {
            // Verify the signature through the public API.
            let isSignatureValid =
            try await SignatureVerifier.verifySignature(
                didKey: signatureVector.publicDIDKey,
                data: Array(message),
                signature: Array(signature),
                options: options,
                jwtAlgorithm: signatureVector.algorithm
            )

            // Compare the result against the official fixture.
            #expect(isSignatureValid == signatureVector.isSignatureValid)
        } catch EllipticalCurveOperationsError.invalidSignatureFormat {
            // An invalid signature format is an acceptable rejection,
            // but only when the fixture expects rejection.
            #expect(signatureVector.isSignatureValid == false)
        }
    }

    @Test(arguments: [
        "ES256", "ES256K"
    ], [
        VerifyOptions(format: .der),
        VerifyOptions(areMalleableSignaturesAllowed: true),
        VerifyOptions(areMalleableSignaturesAllowed: true, format: .der)
    ])
    func `Verifies DER signatures`(
        algorithm: String,
        options: VerifyOptions
    ) async throws {
        // Retrieve the official DER fixture for the supplied algorithm.
        let signatureVector = try #require(
            SignatureHelpers.TestVectorEnum.signatureVectors.first(
                where: {
                    $0.algorithm == algorithm
                    && $0.tags.contains("der-encoded")
                }
            )
        )

        let message = try SignatureHelpers.decodeBase64Fixture(signatureVector.base64Message)
        let signature = try SignatureHelpers.decodeBase64Fixture(signatureVector.base64Signature)
        let isSignatureValid = try await SignatureVerifier.verifySignature(
            didKey: signatureVector.publicDIDKey,
            data: Array(message),
            signature: Array(signature),
            options: options,
            jwtAlgorithm: signatureVector.algorithm
        )

        #expect(isSignatureValid)
    }
}
