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
        let key = try decodePublicKey(publicKey)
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
        let key = try decodePublicKey(publicKey, requiresCompressed: true)
        return Array(key.x963Representation)
    }

    /// Decodes and validates a p256 public key.
    ///
    /// - Parameters:
    ///   - publicKey: A compressed 33-byte or uncompressed 65-byte public key.
    ///   - requiresCompressed: Whether the public key must be compressed. Defaults to `false`.
    /// - Returns: A validated p256 public key.
    ///
    /// - Throws: An error if the public key is invalid.
    internal static func decodePublicKey(
        _ publicKey: [UInt8],
        requiresCompressed: Bool = false
    ) throws -> P256.Signing.PublicKey {
        // Enforce the compressed representation when required.
        if requiresCompressed && publicKey.count != 33 {
            throw EllipticalCurveEncodingError.invalidKeyLength(expected: 33, actual: publicKey.count)
        }

        // Determine and validate the public key representation.
        switch publicKey.count {
            case 33:
                // Validate the compressed public key prefix.
                guard let prefix = publicKey.first, prefix == 0x02 || prefix == 0x03 else {
                    throw EllipticalCurveEncodingError.keyDecodingFailed
                }

                return try P256.Signing.PublicKey(compressedRepresentation: Data(publicKey))
            case 65:
                // Validate the uncompressed public key prefix.
                guard publicKey.first == 0x04 else {
                    throw EllipticalCurveEncodingError.keyDecodingFailed
                }

                return try P256.Signing.PublicKey(x963Representation: Data(publicKey))
            default:
                throw EllipticalCurveEncodingError.unsupportedKeyLength(
                    expected: [33, 65],
                    actual: publicKey.count
                )
        }
    }
}
