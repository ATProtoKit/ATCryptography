//
//  KeyLengthTestCase.swift
//  ATCryptography
//
//  Created by Christopher Jr Riley on 2026-12-08.
//

import Testing

internal enum KeyLengthTestCase: CaseIterable, Sendable, CustomTestStringConvertible {

    case parseMultikey

    case parseDIDKey

    case multibaseToBytes

    case verifySignature

    internal var testDescription: String {
        switch self {
            case .parseMultikey:
                return "Parse Multikey"
            case .parseDIDKey:
                return "Parse DID Key"
            case .multibaseToBytes:
                return "Multibase to Bytes"
            case .verifySignature:
                return "Verify Signature"
        }
    }
}
