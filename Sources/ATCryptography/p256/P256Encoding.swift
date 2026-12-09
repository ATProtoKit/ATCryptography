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

    /// Compresses a p256 public key into its compressed representation.
    ///
    /// - Parameter publicKey: A compressed 33-byte or uncompressed 65-byte public key.
    /// - Returns: A validated 33-byte compressed public key.
    ///
    /// - Throws: An error if the public key is invalid.
    public static func compress(publicKey: [UInt8]) throws -> [UInt8] {
        let key: P256.Signing.PublicKey

        switch publicKey.count {
            case 33:
                // Parse and validate an already-compressed public key.
                key = try decodeCompressedPublicKey(publicKey)
            case 65:
                // Validate the uncompressed public key prefix.
                guard publicKey.first == 0x04 else {
                    throw EllipticalCurveEncodingError.keyDecodingFailed
                }

                // Parse and validate the uncompressed public key.
                key = try P256.Signing.PublicKey(x963Representation: Data(publicKey))
            default:
                throw EllipticalCurveEncodingError.invalidKeyLength(expected: 65, actual: publicKey.count)
        }

        return Array(key.compressedRepresentation)
    }

    /// Decompresses a compressed p256 public key.
    ///
    /// - Parameter publicKey: A 33-byte compressed public key.
    /// - Returns: A 65-byte uncompressed public key.
    ///
    /// - Throws: An error if the public key is invalid.
    public static func decompress(publicKey: [UInt8]) throws -> [UInt8] {
        // Decode and validate the compressed public key.
        let key = try decodeCompressedPublicKey(publicKey)

        // Obtain the uncompressed public key.
        return Array(key.x963Representation)
    }

    /// Decodes and validates a compressed p256 public key.
    ///
    /// - Parameter publicKey: A 33-byte compressed public key.
    /// - Returns: A validated p256 public key.
    ///
    /// - Throws: `EllipticalCurveEncodingError.invalidKeyLength` if the key length is incorrect.\
    /// \
    ///   `EllipticalCurveEncodingError.keyDecodingFailed` if the prefix is invalid.
    private static func decodeCompressedPublicKey(_ publicKey: [UInt8]) throws -> P256.Signing.PublicKey {
        // Require the complete compressed representation.
        guard publicKey.count == 33 else {
            throw EllipticalCurveEncodingError.invalidKeyLength(expected: 33, actual: publicKey.count)
        }

        // Validate the prefix identifying Y-coordinate parity.
        guard let prefix = publicKey.first, prefix == 0x02 || prefix == 0x03 else {
            throw EllipticalCurveEncodingError.keyDecodingFailed
        }

        // Delegate elliptic curve point reconstruction and
        // validation to the native cryptographic implementation.
        return try P256.Signing.PublicKey(compressedRepresentation: Data(publicKey))
    }
}
