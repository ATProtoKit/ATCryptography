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

    // MARK: - DID-based verification

    @Test(arguments:
            SignatureHelpers.TestVectorEnum.signatureVectors,
            SignatureHelpers.VerificationPolicyCase.allCases
    )
    func `Verifies DID signature vectors`(
        signatureVector: SignatureHelpers.TestVector,
        policy: SignatureHelpers.VerificationPolicyCase
    ) async throws {
        // Decode the official fixture data.
        let message = try SignatureHelpers.decodeBase64Fixture(signatureVector.base64Message)
        let signature = try SignatureHelpers.decodeBase64Fixture(signatureVector.base64Signature)

        // Verify through the general DID-based API.
        try await expectVerification(signatureVector: signatureVector, policy: policy) {
            try await SignatureVerifier.verifySignature(
                didKey: signatureVector.publicDIDKey,
                data: Array(message),
                signature: Array(signature),
                options: policy.options,
                jwtAlgorithm: signatureVector.algorithm
            )
        }
    }

    // MARK: - Direct public key verification

    @Test(
        arguments: SignatureHelpers.TestVectorEnum.signatureVectors,
        SignatureHelpers.VerificationPolicyCase.allCases
    )
    func `Verifies public key signature vectors`(
        signatureVector: SignatureHelpers.TestVector,
        policy: SignatureHelpers.VerificationPolicyCase
    ) async throws {
        // Decode the official fixture data.
        let message = try SignatureHelpers.decodeBase64Fixture(signatureVector.base64Message)
        let signature = try SignatureHelpers.decodeBase64Fixture(signatureVector.base64Signature)
        let publicKey = try Multibase.multibaseToBytes(multibase: signatureVector.publicMultibaseKey)

        // Verify through the corresponding elliptic curve API.
        switch signatureVector.algorithm {
            case "ES256":
                try await expectVerification(
                    signatureVector: signatureVector,
                    policy: policy
                ) {
                    try await P256Operations.verifySignature(
                        publicKey: publicKey,
                        data: Array(message),
                        signature: Array(signature),
                        options: policy.options
                    )
                }

            case "ES256K":
                try await expectVerification(
                    signatureVector: signatureVector,
                    policy: policy
                ) {
                    try await K256Operations.verifySignature(
                        publicKey: publicKey,
                        data: Array(message),
                        signature: Array(signature),
                        options: policy.options
                    )
                }

            default:
                Issue.record("Unsupported algorithm: \(signatureVector.algorithm)")
        }
    }

    // MARK: - Public key consistency

    @Test(arguments: SignatureHelpers.TestVectorEnum.signatureVectors)
    func `Verifies fixture public key consistency`(
        signatureVector: SignatureHelpers.TestVector
    ) throws {
        // Decode the fixture's compressed public key and parse the fixture's DID.
        let expectedPublicKey = try Multibase.multibaseToBytes(multibase: signatureVector.publicMultibaseKey)
        let parsedDID = try DIDKey.parseDIDKey(signatureVector.publicDIDKey)

        // Ensure the DID identifies the expected algorithm.
        #expect(parsedDID.jwtAlgorithm == signatureVector.algorithm)
        #expect(expectedPublicKey.count == 33)

        // Convert the parsed key into the same representation
        // as the fixture before comparing the bytes.
        let compressedPublicKey: [UInt8]

        switch signatureVector.algorithm {
            case "ES256":
                compressedPublicKey = try P256Encoding.compress(publicKey: parsedDID.keyBytes)
            case "ES256K":
                compressedPublicKey = try K256Encoding.compress(publicKey: parsedDID.keyBytes)
            default:
                Issue.record("Unsupported algorithm: \(signatureVector.algorithm)")
                return
        }

        // Both representations must identify the same public key.
        #expect(compressedPublicKey == expectedPublicKey)
    }

    // MARK: - Shared assertions

    private func expectVerification(
        signatureVector: SignatureHelpers.TestVector,
        policy: SignatureHelpers.VerificationPolicyCase,
        operation: () async throws -> Bool
    ) async throws {
        // Determine the expected result independently.
        let expectedValidity = policy.expectedValidity(for: signatureVector)

        do {
            // Execute the supplied verification operation.
            let actualValidity = try await operation()
            #expect(actualValidity == expectedValidity)
        } catch EllipticalCurveOperationsError.invalidSignatureFormat {
            // Accept this error only where the existing API permits format-based rejection.
            #expect(policy.allowsFormatError(for: signatureVector))
            #expect(expectedValidity == false)
        }
    }
}
