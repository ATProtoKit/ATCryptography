//
//  P256Plugin.swift
//  ATCryptography
//
//  Created by Christopher Jr Riley on 2025-03-06.
//

import Foundation

/// A plugin for handling p256 `did:key` operations.
public struct P256Plugin: DIDKeyPlugin {

    /// The prefix associated with this `did:key` implementation.
    public static let prefix: [UInt8] = p256DIDPrefix

    /// The JSON Web Token (JWT) algorithm associated with this key type.
    public static let jwtAlgorithm: String = p256JWTAlgorithm

    /// Verifies a decentralized identifier (DID)-based signature.
    ///
    /// - Parameters:
    ///   - did: The DID of the signer.
    ///   - message: The original message that was signed.
    ///   - signature: The signature to verify.
    ///   - options: Optional verification settings.
    /// - Returns: `true` if the signature is valid, or `false` if not.
    ///
    /// - Throws: An error if the DID is not a valid p256 `did:key`.
    public static func verifySignature(did: String, message: [UInt8], signature: [UInt8], options: VerifyOptions? = nil) async throws -> Bool {
        return try await P256Operations.verifyDIDSignature(did: did, data: message, signature: signature, options: options)
    }

    /// Compresses a p256 public key.
    ///
    /// - Parameter publicKey: A compressed SEC1 (33 bytes), raw (64 bytes), or uncompressed SEC1
    /// (65 bytes) public key.
    /// - Returns: A 33-byte compressed public key.
    ///
    /// - Throws: An error if the public key is invalid.
    public static func compress(publicKey: [UInt8]) throws -> [UInt8] {
        return try P256Encoding.compress(publicKey: publicKey)
    }

    /// Decompresses a compressed p256 public key.
    ///
    /// - Parameter publicKey: A 33-byte compressed SEC1 public key.
    /// - Returns: A 64-byte raw public key.
    ///
    /// - Throws: An error if the public key is invalid.
    public static func decompress(publicKey: [UInt8]) throws -> [UInt8] {
        return try P256Encoding.decompress(publicKey: publicKey)
    }
}
