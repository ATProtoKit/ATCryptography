//
//  P256Keypair.swift
//  ATCryptography
//
//  Created by Christopher Jr Riley on 2025-03-06.
//

import Foundation
@preconcurrency import Crypto

/// A cryptographic keypair for p256.
public struct P256Keypair: SigningKeypair, ExportableKeypair, Sendable {

    /// The JSON Web Token (JWT) signing algorithm used.
    public let jwtAlgorithm: String = p256JWTAlgorithm

    /// The private key used for signing.
    private let privateKey: P256.Signing.PrivateKey

    /// Indicates whether the private key can be exported.
    private let isExportable: Bool

    /// The public key corresponding to the private key.
    private let publicKey: P256.Signing.PublicKey

    /// Initializes a `P256Keypair` with a given private key.
    ///
    /// - Parameters:
    ///   - privateKey: The private key in raw bytes.
    ///   - isExportable: Indicates whether the private key can be exported.
    ///
    /// - Throws: An error if the private key is invalid.
    private init(privateKey: [UInt8], isExportable: Bool) throws {
        self.privateKey = try P256.Signing.PrivateKey(rawRepresentation: privateKey)
        self.publicKey = self.privateKey.publicKey
        self.isExportable = isExportable
    }

    /// Generates a new random `P256Keypair`.
    ///
    /// This is a factory method to create a private and public key pair. All instance methods
    /// for this instance will only apply to the keypair.
    ///
    /// - Parameter isExportable: Indicates whether the private key can be exported.
    /// Defaults to `false`.
    /// - Returns: A new `P256Keypair` instance.
    public static func create(isExportable: Bool = false) throws -> P256Keypair {
        let privateKey = P256.Signing.PrivateKey()
        return try P256Keypair(privateKey: Array(privateKey.rawRepresentation), isExportable: isExportable)
    }

    /// Imports a `P256Keypair` from an existing private key.
    ///
    /// - Parameters:
    ///   - privateKey: The private key as a hex string or raw byte array.
    ///   - isExportable: Indicates whether the private key can be exported.
    /// Defaults to `false`.
    /// - Returns: A `P256Keypair` instance.
    ///
    /// - Throws: An error if the private key is invalid.
    public static func `import`<Key: DataConvertible>(privateKey: Key, isExportable: Bool = false) throws -> P256Keypair {
        let privateKeyBytes = privateKey.toData().map { $0 }
        return try P256Keypair(privateKey: privateKeyBytes, isExportable: isExportable)
    }

    /// Returns the public key in its compressed representation.
    ///
    /// - Returns: A 33-byte compressed public key.
    public func publicKeyBytes() -> [UInt8] {
        return Array(publicKey.compressedRepresentation)
    }

    /// Returns the compressed public key as a string in the specified encoding.
    ///
    /// - Parameter encoding: The encoding format. Defaults to `.base64urlpad`.
    /// - Returns: The encoded compressed public key.
    ///
    /// - Throws: `MultibaseError.unsupportedMultibase` if the encoding is not supported.
    public func publicKeyAsString(using encoding: Multibase.MultibaseEncoding = .base64urlpad) throws -> String {
        return try Multibase.bytesToMultibase(bytes: publicKeyBytes(), encoding: encoding)
    }

    /// Returns the `did:key` for this keypair.
    ///
    /// - Returns: The formatted `did:key` string.
    public func did() throws -> String {
        do {
            return try DIDKey.formatDIDKey(jwtAlgorithm: jwtAlgorithm, keyBytes: publicKeyBytes())
        } catch {
            throw error
        }
    }

    /// Signs a message using the private key.
    ///
    /// - Parameter message: The message to sign.
    /// - Returns: The signature as a byte array.
    ///
    /// - Throws: An error if signing fails.
    public func sign(message: [UInt8]) async throws -> [UInt8] {
        let signature = try privateKey.signature(for: Data(message))

        guard let normalizedSignature = ECDSASignatureHelpers.normalize(
            Array(signature.rawRepresentation),
            curve: .p256
        ) else {
            throw EllipticalCurveOperationsError.invalidSignatureFormat
        }

        return normalizedSignature
    }

    /// Exports the private key in raw byte format.
    ///
    /// - Returns: The private key as a byte array.
    ///
    /// - Throws: `EllipticalCurveKeypairError.privateKeyNotExportable` if the keypair is not exportable.
    public func export() async throws -> [UInt8] {
        guard isExportable else {
            throw EllipticalCurveKeypairError.privateKeyNotExportable
        }
        return Array(privateKey.rawRepresentation)
    }
}
