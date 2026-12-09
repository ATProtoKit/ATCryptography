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

    /// Compresses a p256 public key into its SEC1 representation.
    ///
    /// The supplied public key may be in compressed SEC1 format (33 bytes), raw format (64 bytes), or
    /// uncompressed SEC1 format (65 bytes).
    ///
    /// - Parameter publicKey: The public key as a byte array.
    /// - Returns: A validated 33-byte compressed public key.
    ///
    /// - Throws: An error if the public key has an unsupported length, an invalid prefix, or does not
    /// represent a valid point on the curve.
    public static func compress(publicKey: [UInt8]) throws -> [UInt8] {
        let key: P256.Signing.PublicKey

        switch publicKey.count {
            case 33:
                // Parse and validate an already-compressed public key.
                key = try decodeCompressedPublicKey(publicKey)

            case 64:
                // Parse the raw X and Y coordinates.
                key = try P256.Signing.PublicKey(
                    rawRepresentation: Data(publicKey)
                )

            case 65:
                // Ensure that the public key contains the
                // correct uncompressed SEC1 prefix.
                guard publicKey.first == 0x04 else {
                    throw EllipticalCurveEncodingError.keyDecodingFailed
                }

                // Parse the complete ANSI X9.63 representation.
                key = try P256.Signing.PublicKey(
                    x963Representation: Data(publicKey)
                )

            default:
                throw EllipticalCurveEncodingError.invalidKeyLength(expected: 65, actual: publicKey.count)
        }

        return Array(key.compressedRepresentation)
    }

    /// Decompresses a compressed p256 public key.
    ///
    /// - Parameters:
    ///   - publicKey: A 33-byte compressed SEC1 public key.
    ///   - shouldAddPrefix: Determines whether to return the 65-byte ANSI X9.63 representation instead of
    ///   the 64-byte raw representation. Defaults to `false`.
    /// - Returns: The uncompressed public key.
    ///
    /// - Throws: An error if the compressed public key cannot be decoded or validated.
    public static func decompress(
        publicKey: [UInt8],
        shouldAddPrefix: Bool = false
    ) throws -> [UInt8] {
        // Decode and validate the compressed public key.
        let key = try decodeCompressedPublicKey(publicKey)

        // Return the complete uncompressed SEC1 representation when the caller requests the prefix.
        if shouldAddPrefix {
            return Array(key.x963Representation)
        }

        // Otherwise, preserve the existing raw representation.
        return Array(key.rawRepresentation)
    }

    /// Decodes and validates a compressed p256 public key.
    ///
    /// - Parameter publicKey: A 33-byte compressed SEC1 public key.
    /// - Returns: A validated p256 public key.
    ///
    /// - Throws: `EllipticalCurveEncodingError.invalidKeyLength` if the key length is incorrect.\
    /// \
    ///   `EllipticalCurveEncodingError.keyDecodingFailed` if the prefix is invalid.
    private static func decodeCompressedPublicKey(_ publicKey: [UInt8]) throws -> P256.Signing.PublicKey {
        // Require the complete compressed SEC1 representation.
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
