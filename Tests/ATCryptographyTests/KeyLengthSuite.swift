//
//  KeyLengthSuite.swift
//  ATCryptography
//
//  Created by Christopher Jr Riley on 2026-12-08.
//

import Foundation
import Testing
@testable import ATCryptography

@Suite
struct `Base58 public key length limit` {

    private static let oversizedMultikey = "z" + String(repeating: "a", count: 200_000)

    // Taken from @atproto/crypto (key-length.test.ts):
    // https://github.com/bluesky-social/atproto/blob/7efcd999fe8fa2df447cc771b63c48c03a5e017d/packages/crypto/tests/key-length.test.ts
    @Test(arguments: KeyLengthTestCase.allCases)
    func `Rejects oversized public keys`(testCase: KeyLengthTestCase) async {
        let multikey = Self.oversizedMultikey
        let didKey = "did:key:" + multikey

        do {
            // Exercise the corresponding public API.
            switch testCase {
                case .parseMultikey:
                    _ = try DIDKey.parseMultikey(multikey)

                case .parseDIDKey:
                    _ = try DIDKey.parseDIDKey(didKey)

                case .verifySignature:
                    _ = try await SignatureVerifier.verifySignature(
                        didKey: didKey,
                        data: [UInt8](repeating: 0, count: 32),
                        signature: [UInt8](repeating: 0, count: 64)
                    )
                case .multibaseToBytes:
                    _ = try Multibase.multibaseToBytes(
                        multibase: multikey
                    )
            }

            // Reaching this point means the oversized key
            // was not rejected as expected.
            Issue.record("The oversized public key was not rejected.")

        } catch ATCryptographyToolsError.base58KeyTooLong(let maximum) {
            // Ensure the key was rejected by the intended
            // length-protection policy.
            #expect(maximum == 128)

        } catch {
            // An unrelated error does not demonstrate that
            // the length-protection policy was enforced.
            Issue.record("Unexpected error type: \(type(of: error))")
        }
    }
}
