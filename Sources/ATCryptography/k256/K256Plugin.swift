//
//  K256Plugin.swift
//  ATCryptography
//
//  Created by Christopher Jr Riley on 2025-03-07.
//

import Foundation

/// A plugin for handling k256 `did:key` operations.
public struct K256Plugin: DIDKeyPlugin {

    /// The prefix associated with this `did:key` implementation.
    public static let prefix: [UInt8] = k256DIDPrefix

    /// The JSON Web Token (JWT) algorithm associated with this key type.
    public static let jwtAlgorithm: String = k256JWTAlgorithm

    /// Verifies a decentralized identifier (DID)-based signature.
    ///
    /// - Parameters:
    ///   - did: The signer's `did:key` containing a compressed public key.
    ///   - message: The original message that was signed.
    ///   - signature: The signature to verify.
    ///   - options: Optional verification settings.
    /// - Returns: `true` if the signature is valid, otherwise `false`.
    ///
    /// - Throws: An error if the DID is not a valid k256 `did:key`.
    public static func verifySignature(did: String, message: [UInt8], signature: [UInt8], options: VerifyOptions? = nil) async throws -> Bool {
        return try await K256Operations.verifyDIDSignature(did: did, data: message, signature: signature, options: options)
    }

    /// Encodes a k256 public key into its Multikey representation.
    ///
    /// - Parameter publicKey: A compressed 33-byte or uncompressed 65-byte public key.
    /// - Returns: A validated 33-byte compressed public key.
    ///
    /// - Throws: An error if the public key is invalid.
    public static func encodePublicKey(_ publicKey: [UInt8]) throws -> [UInt8] {
        // Delegate compression and validation to the existing encoding service.
        return try K256Encoding.compress(publicKey: publicKey)
    }

    /// Decodes a k256 public key extracted from a Multikey.
    ///
    /// - Parameter publicKey: A 33-byte compressed public key.
    /// - Returns: A 65-byte uncompressed public key.
    ///
    /// - Throws: An error if the public key is invalid.
    public static func decodePublicKey(_ publicKey: [UInt8]) throws -> [UInt8] {
        // Delegate decompression and validation to the existing encoding service.
        return try K256Encoding.decompress(publicKey: publicKey)
    }
}
