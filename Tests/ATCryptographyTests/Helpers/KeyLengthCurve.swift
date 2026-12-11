//
//  KeyLengthCurve.swift
//  ATCryptography
//
//  Created by Christopher Jr Riley on 2026-12-08.
//

import Testing
@testable import ATCryptography

internal enum KeyLengthCurve: CaseIterable, Sendable, CustomTestStringConvertible {

    /// The k256 elliptic curve.
    case k256

    /// The p256 elliptic curve.
    case p256

    internal var testDescription: String {
        switch self {
            case .k256:
                return "k256"

            case .p256:
                return "p256"
        }
    }

    internal var expectedJWTAlgorithm: String {
        switch self {
            case .k256:
                return "ES256K"

            case .p256:
                return "ES256"
        }
    }

    internal func createDIDKey() throws -> String {
        // Generate a keypair using the selected elliptic curve.
        switch self {
            case .k256:
                return try K256Keypair.create().did()
            case .p256:
                return try P256Keypair.create().did()
        }
    }
}
