//
//  K256Encoding.swift
//  ATCryptography
//
//  Created by Christopher Jr Riley on 2025-03-07.
//

import Foundation
import P256K

/// A collection of utility methods for handling k256 public key encoding.
public struct K256Encoding {

    /// Compresses a k256 public key into its compressed representation.
    ///
    /// - Parameter publicKey: A compressed 33-byte or uncompressed 65-byte public key.
    /// - Returns: A validated 33-byte compressed public key.
    ///
    /// - Throws: An error if the public key is invalid.
    public static func compress(publicKey: [UInt8]) throws -> [UInt8] {
        let key = try decodePublicKey(publicKey)

        // Return the validated key if it is already compressed.
        if key.format == .compressed {
            return Array(key.dataRepresentation)
        }

        // Preserve the original Y-coordinate parity during compression.
        let compressedKey = P256K.Signing.PublicKey(xonlyKey: key.xonly)

        return Array(compressedKey.dataRepresentation)
    }

    /// Decompresses a compressed k256 public key.
    ///
    /// - Parameter publicKey: A 33-byte compressed public key.
    /// - Returns: A 65-byte uncompressed public key.
    ///
    /// - Throws: An error if the public key is invalid.
    public static func decompress(publicKey: [UInt8]) throws -> [UInt8] {
        // Decode and validate the compressed public key.
        let key = try decodePublicKey(publicKey, requiresCompressed: true)

        // Obtain the uncompressed public key.
        return Array(key.uncompressedRepresentation)
    }

    /// Decodes and validates a k256 public key.
    ///
    /// - Parameters:
    ///   - publicKey: A compressed 33-byte or uncompressed 65-byte public key.
    ///   - requiresCompressed: Whether the public key must be compressed. Defaults to `false`.
    /// - Returns: A validated k256 public key.
    ///
    /// - Throws: An error if the public key is invalid.
    internal static func decodePublicKey(
        _ publicKey: [UInt8],
        requiresCompressed: Bool = false
    ) throws -> P256K.Signing.PublicKey {
        // Enforce the compressed representation when required.
        if requiresCompressed && publicKey.count != P256K.Format.compressed.length {
            throw EllipticalCurveEncodingError.invalidKeyLength(
                expected: P256K.Format.compressed.length,
                actual: publicKey.count
            )
        }

        let format: P256K.Format

        // Determine and validate the public key representation.
        switch publicKey.count {
            case P256K.Format.compressed.length:
                guard let prefix = publicKey.first,
                      prefix == 0x02 || prefix == 0x03 else {
                    throw EllipticalCurveEncodingError.keyDecodingFailed
                }

                format = .compressed
            case P256K.Format.uncompressed.length:
                guard publicKey.first == 0x04 else {
                    throw EllipticalCurveEncodingError.keyDecodingFailed
                }

                format = .uncompressed
            default:
                throw EllipticalCurveEncodingError.unsupportedKeyLength(
                    expected: [
                        P256K.Format.compressed.length,
                        P256K.Format.uncompressed.length
                    ],
                    actual: publicKey.count
                )
        }

        // Delegate elliptic curve point validation to P256K.
        do {
            return try P256K.Signing.PublicKey(
                dataRepresentation: Data(publicKey),
                format: format
            )
        } catch {
            throw EllipticalCurveEncodingError.keyDecodingFailed
        }
    }
}
