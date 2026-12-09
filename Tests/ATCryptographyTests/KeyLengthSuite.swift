//
//  KeyLengthSuite.swift
//  ATCryptography
//
//  Created by Christopher Jr Riley on 2026-12-08.
//

import Foundation
import Dispatch
import Testing
@testable import ATCryptography

@Suite
struct `Base58 public key length limit` {

    private static let oversizedMultikey = "z" + String(repeating: "a", count: 200_000)

    // Taken from @atproto/crypto (key-length.test.ts):
    // https://github.com/bluesky-social/atproto/blob/7efcd999fe8fa2df447cc771b63c48c03a5e017d/packages/crypto/tests/key-length.test.ts
    @Test(arguments: KeyLengthCurve.allCases)
    func `Still decodes the largest supported keys`(
        curve: KeyLengthCurve
    ) throws {
        // Generate a keypair using the selected elliptic curve.
        let keypair = try curve.createKeypair()
        let didKey = try keypair.did()
        let parsedDIDKey = try DIDKey.parseDIDKey(didKey)

        // Verify the JWT algorithm against the official expected value.
        try #require(
            parsedDIDKey.jwtAlgorithm == curve.expectedJWTAlgorithm,
            "The parsed JWT algorithm must match the expected algorithm."
        )

        // Obtain the uncompressed public key representation.
        let uncompressedPublicKey: [UInt8]

        switch curve {
            case .k256:
                // K-256 already returns the 65-byte uncompressed public key.
                uncompressedPublicKey = parsedDIDKey.keyBytes
            case .p256:
                try #require(
                    parsedDIDKey.keyBytes.count == 64,
                    "The raw p256 public key must contain 64 bytes."
                )
                uncompressedPublicKey = [0x04] + parsedDIDKey.keyBytes
        }

        // Legacy DID document verification methods use uncompressed 65-byte public keys.
        try #require(
            uncompressedPublicKey.count == 65,
            "The uncompressed public key must contain 65 bytes."
        )

        // Encode the uncompressed key using Base58 multibase.
        let multibase = try Multibase.bytesToMultibase(bytes: uncompressedPublicKey, encoding: .base58btc)

        // Decode the multibase representation back into bytes.
        let decodedPublicKey = try Multibase.multibaseToBytes(multibase: multibase)

        // Verify that the original public key was preserved.
        #expect(
            decodedPublicKey == uncompressedPublicKey,
            "The decoded public key must match the original public key."
        )
    }

    // Taken from @atproto/crypto (key-length.test.ts):
    // https://github.com/bluesky-social/atproto/blob/7efcd999fe8fa2df447cc771b63c48c03a5e017d/packages/crypto/tests/key-length.test.ts
    @Test(arguments: KeyLengthTestCase.allCases)
    func `Rejects oversized public keys`(testCase: KeyLengthTestCase) async {
        await expectOversizedKeyRejection(testCase)
    }

    private func expectOversizedKeyRejection(_ testCase: KeyLengthTestCase) async {
        // Reuse the official oversized public key fixture.
        let multikey = Self.oversizedMultikey

        do {
            // Exercise the corresponding public API.
            switch testCase {
                case .parseMultikey:
                    _ = try DIDKey.parseMultikey(multikey)
                case .parseDIDKey:
                    _ = try DIDKey.parseDIDKey("did:key:" + multikey)
                case .multibaseToBytes:
                    _ = try Multibase.multibaseToBytes(multibase: multikey)
                case .verifySignature:
                    _ = try await SignatureVerifier.verifySignature(
                        didKey: "did:key:" + multikey,
                        data: [UInt8](repeating: 0, count: 32),
                        signature: [UInt8](repeating: 0, count: 64)
                    )
            }

            // Reaching this point means the expected rejection did not occur.
            Issue.record("\(testCase.testDescription) did not reject the oversized public key.")
        } catch ATCryptographyToolsError.base58KeyTooLong(let maximum) {
            // Verify that rejection occurred for the intended reason.
            #expect(maximum == 128, "The Base58 length limit must be 128 characters.")
        } catch {
            // Record unexpected errors without logging the excessively large public key.
            Issue.record("\(testCase.testDescription) returned an unexpected error type: \(type(of: error))")
        }
    }

    // Taken from @atproto/crypto (key-length.test.ts):
    // https://github.com/bluesky-social/atproto/blob/7efcd999fe8fa2df447cc771b63c48c03a5e017d/packages/crypto/tests/key-length.test.ts
    @Test
    func `Rejects oversized public keys within 100 milliseconds`() async {
        // Initialize the shared fixture before starting the timer.
        _ = Self.oversizedMultikey

        // Capture the starting monotonic timestamp.
        let start = DispatchTime.now().uptimeNanoseconds

        // Exercise all four public APIs sequentially.
        for testCase in KeyLengthTestCase.allCases {
            await expectOversizedKeyRejection(testCase)
        }

        // Calculate the combined elapsed time.
        let end = DispatchTime.now().uptimeNanoseconds
        let elapsedNanoseconds = end - start

        // The official implementation requires all four operations to finish in less than 100 milliseconds.
        let maximumNanoseconds: UInt64 = 100_000_000

        // Convert the elapsed time for readable test diagnostics.
        let elapsedMilliseconds = Double(elapsedNanoseconds) / 1_000_000

        // Verify the original upstream performance threshold.
        #expect(
            elapsedNanoseconds < maximumNanoseconds,
            "Oversized key rejection took \(elapsedMilliseconds) milliseconds."
        )
    }
}
