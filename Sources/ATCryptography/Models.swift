//
//  Models.swift
//  ATCryptography
//
//  Created by Christopher Jr Riley on 2025-03-05.
//

import Foundation

/// A protocol that defines a signing mechanism.
///
/// Implementing types must specify the JSON Web Token (JWT) signing algorithm and provide a
/// method for signing a given message.
public protocol Signer {

    /// The JSON Web Token (JWT) signing algorithm used.
    var jwtAlgorithm: String { get }

    /// Signs a given message and returns the resulting signature.
    ///
    /// - Parameter message: The message to sign.
    /// - Returns: The signature as an array of bytes.
    ///
    /// - Throws: An error if the signing process fails.
    func sign(message: [UInt8]) async throws -> [UInt8]
}

/// A protocol for entities that can provide a decentralized identifier (DID).
public protocol DIDable {

    /// Returns the decentralized identifier (DID) of the implementing entity.
    func did() throws -> String
}

/// A protocol for cryptographic keypairs.
public protocol Keypair {

    /// Returns the public key of the keypair.
    ///
    /// The representation of the public key depends on the type of keypair.
    ///
    /// - Returns: The public key as an array of bytes.
    func publicKeyBytes() -> [UInt8]
}

/// A typealias for cryptographic keypairs that can sign messages and provide a
/// decentralized identifier (DID).
public typealias SigningKeypair = Keypair & Signer & DIDable


/// A protocol for cryptographic keypairs that support private key export.
///
/// Whether the private key can be exported depends on the implementing
/// keypair's export policy.
public protocol ExportableKeypair: Keypair {

    /// Exports the private key in its serialized representation.
    ///
    /// The representation of the private key depends on the type of keypair.
    ///
    /// - Returns: The private key as an array of bytes.
    ///
    /// - Throws: An error if the private key is not exportable or if the export
    ///   process fails.
    func export() async throws -> [UInt8]
}

/// A protocol for encoding and decoding public keys used in Multikeys.
///
/// The public key representation depends on the implementing key type.
public protocol MultikeyPublicKeyEncoding {

    /// Encodes a public key into the representation required by a Multikey.
    ///
    /// The returned bytes do not include the Multikey's binary prefix.
    ///
    /// - Parameter publicKey: The public key in a supported representation.
    /// - Returns: The validated public key in its required Multikey representation.
    /// - Throws: An error if the public key is invalid or cannot be encoded.
    static func encodePublicKey(_ publicKey: [UInt8]) throws -> [UInt8]

    /// Decodes a public key extracted from a Multikey.
    ///
    /// The supplied bytes must not include the Multikey's binary prefix.
    ///
    /// - Parameter publicKey: The public key in its Multikey representation.
    /// - Returns: The validated public key in the implementing key type's decoded
    ///   representation.
    /// - Throws: An error if the public key is invalid or cannot be decoded.
    static func decodePublicKey(_ publicKey: [UInt8]) throws -> [UInt8]
}

/// A protocol representing a plugin for handling `did:key` operations.
///
/// This includes public key encoding, decoding, and signature verification.
public protocol DIDKeyPlugin: MultikeyPublicKeyEncoding, Sendable {

    /// The binary prefix associated with this `did:key` implementation.
    static var prefix: [UInt8] { get }

    /// The JSON Web Token (JWT) algorithm associated with this key type.
    static var jwtAlgorithm: String { get }

    /// Verifies a decentralized identifier (DID)-based signature.
    ///
    /// - Parameters:
    ///   - did: The `did:key` string associated with the signer.
    ///   - message: The original message that was signed.
    ///   - signature: The signature to verify.
    ///   - options: Optional verification settings.
    /// - Returns: `true` if the signature is valid, otherwise `false`.
    ///
    /// - Throws: An error if the DID is invalid or signature verification fails.
    static func verifySignature(did: String, message: [UInt8], signature: [UInt8], options: VerifyOptions?) async throws -> Bool
}

/// Options for cryptographic signature verification.
///
/// This includes optional settings for allowing malleable signatures.
public struct VerifyOptions: Sendable {

    /// Whether high-S signatures are permitted during verification.
    ///
    /// If `nil`, high-S signatures are not permitted.
    public let areMalleableSignaturesAllowed: Bool?

    /// The required encoding of the signature. Optional.
    ///
    /// If `nil`, only compact signatures are permitted unless malleable signatures are allowed, in which
    /// case both compact and DER-encoded signatures are permitted.
    public let format: SignatureFormat?

    /// Creates an instance of `VerifyOptions`.
    ///
    /// - Parameters:
    ///   - areMalleableSignaturesAllowed: Whether high-S signatures are permitted. Defaults to `false`.
    ///   - format: The required signature encoding. Defaults to `nil`.
    public init(areMalleableSignaturesAllowed: Bool? = false, format: SignatureFormat? = nil) {
        self.areMalleableSignaturesAllowed = areMalleableSignaturesAllowed
        self.format = format
    }

    /// The supported ECDSA signature encoding formats.
    public enum SignatureFormat: Sendable {

        /// A fixed-width concatenation of the signature scalars.
        case compact

        /// An ASN.1 Distinguished Encoding Rules representation.
        case der
    }
}
