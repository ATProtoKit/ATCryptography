//
//  P256Encoding.swift
//  ATCryptography
//
//  Created by Christopher Jr Riley on 2025-03-06.
//

import Foundation
import Crypto

/// A collection of utility functions for handling p256 public key encoding.
public struct P256Encoding {

    /// Compresses an uncompressed p256 public key.
    ///
    /// The public key must have exactly 65 bytes and the first prefix should be `0x04`. However,
    /// the prefix will automatically be added if it's 64 bytes instead.
    ///
    /// - Note: The prefix will be added automatically if If the public key has 64 bytes, then the prefix will be added automatically.
    ///
    /// - Parameter publicKey: The uncompressed public key as a byte array. Must have exactly
    /// 65 bytes and contain.
    /// - Returns: The compressed public key as a 33-byte array.
    ///
    /// - Throws: `EllipticalCurveEncodingError.invalidKeyLength` if the key length is incorrect.
    public static func compress(publicKey: [UInt8]) throws -> [UInt8] {
        let rawKey: [UInt8]

        switch publicKey.count {
            case 65 where publicKey.first == 0x04:
                // Remove the uncompressed prefix (0x04).
                rawKey = Array(publicKey.dropFirst())

            case 64:
                // Already in raw format.
                rawKey = publicKey

            default:
                throw EllipticalCurveEncodingError.invalidKeyLength(expected: 65, actual: publicKey.count)
        }

        let key = try P256.Signing.PublicKey(rawRepresentation: Data(rawKey))
        return Array(key.compressedRepresentation)
    }

    /// Decompresses a compressed p256 public key.
    ///
    /// - Parameters:
    ///   - publicKey: A 33-byte compressed public key beginning with either `0x02` or `0x03`.
    ///   - shouldAddPrefix: Whether to return the 65-byte ANSI X9.63 representation instead of the 64-byte
    ///   raw representation. Defaults to `false`.
    /// - Returns: The uncompressed public key.
    ///
    /// - Throws: `EllipticalCurveEncodingError.invalidKeyLength` if the supplied key does not have the
    /// required length or prefix, or an error if public key decoding fails.
    public static func decompress(
        publicKey: [UInt8],
        shouldAddPrefix: Bool = false
    ) throws -> [UInt8] {
        // Ensure that the input is a compressed SEC1 public key.
        guard publicKey.count == 33, let prefix = publicKey.first, prefix == 0x02 || prefix == 0x03 else {
            throw EllipticalCurveEncodingError.invalidKeyLength(expected: 33, actual: publicKey.count)
        }

        // Delegate point reconstruction and public key validation
        // entirely to the native cryptographic implementation.
        let key = try P256.Signing.PublicKey(compressedRepresentation: Data(publicKey))

        // Select the requested uncompressed representation.
        if shouldAddPrefix {
            return Array(key.x963Representation)
        }

        return Array(key.rawRepresentation)
    }
}
