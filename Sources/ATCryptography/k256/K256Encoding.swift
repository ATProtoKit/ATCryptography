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

    /// Compresses a k256 public key into its compressed SEC1 representation.
    ///
    /// - Parameter publicKey: A compressed 33-byte or uncompressed 65-byte SEC1 public key.
    /// - Returns: A validated 33-byte compressed public key.
    ///
    /// - Throws: An error if the public key is invalid.
    public static func compress(publicKey: [UInt8]) throws -> [UInt8] {
        let inputFormat: P256K.Format

        // Determine the supplied public key representation.
        switch publicKey.count {
            case 33:
                inputFormat = .compressed
            case 65:
                inputFormat = .uncompressed
            default:
                throw EllipticalCurveEncodingError.invalidKeyLength(
                    expected: 65,
                    actual: publicKey.count
                )
        }

        // Parse and validate the original public key.
        let key = try decodePublicKey(publicKey, format: inputFormat)

        // Return the validated key if it is already compressed.
        if inputFormat == .compressed {
            return Array(key.dataRepresentation)
        }

        // Reconstruct the compressed public key using the validated X coordinate and original Y-coordinate parity.
        let compressedKey = P256K.Signing.PublicKey(xonlyKey: key.xonly)
        return Array(compressedKey.dataRepresentation)
    }

    /// Decompresses a compressed k256 public key.
    ///
    /// - Parameter publicKey: A 33-byte compressed SEC1 public key.
    /// - Returns: A 65-byte uncompressed SEC1 public key.
    ///
    /// - Throws: An error if the public key is invalid.
    public static func decompress(publicKey: [UInt8]) throws -> [UInt8] {
        // Parse and validate the compressed public key.
        let key = try decodePublicKey(
            publicKey,
            format: .compressed
        )

        // Obtain the complete uncompressed SEC1 representation.
        return Array(key.uncompressedRepresentation)
    }

    /// Decodes and validates a k256 public key.
    ///
    /// - Parameters:
    ///   - publicKey: The serialized public key.
    ///   - format: The representation of the supplied public key.
    /// - Returns: A validated k256 public key.
    ///
    /// - Throws: An error if the public key is invalid.
    private static func decodePublicKey(
        _ publicKey: [UInt8],
        format: P256K.Format
    ) throws -> P256K.Signing.PublicKey {
        // Ensure the key length matches the supplied format.
        guard publicKey.count == format.length else {
            throw EllipticalCurveEncodingError.invalidKeyLength(
                expected: format.length,
                actual: publicKey.count
            )
        }

        // Validate the SEC1 prefix for the supplied representation.
        switch format {
            case .compressed:
                guard let prefix = publicKey.first,
                      prefix == 0x02 || prefix == 0x03 else {
                    throw EllipticalCurveEncodingError.keyDecodingFailed
                }

            case .uncompressed:
                guard publicKey.first == 0x04 else {
                    throw EllipticalCurveEncodingError.keyDecodingFailed
                }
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
