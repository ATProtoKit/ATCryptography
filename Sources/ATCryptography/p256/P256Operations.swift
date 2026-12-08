//
//  P256Operations.swift
//  ATCryptography
//
//  Created by Christopher Jr Riley on 2025-03-06.
//

import Foundation
import Crypto

/// A collection of cryptographic operations related to p256.
public struct P256Operations {

    /// Verifies a DID-based signature.
    ///
    /// - Parameters:
    ///   - did: The DID of the signer.
    ///   - data: The original message that was signed.
    ///   - signature: The signature to verify.
    ///   - options: Optional verification settings. Optional. Defaults to `nil`.
    /// - Returns: `true` if the signature is valid, otherwise `false`.
    ///
    /// - Throws: An error if the DID is not a valid p256 `did:key`.
    public static func verifyDIDSignature(did: String, data: [UInt8], signature: [UInt8], options: VerifyOptions? = nil) async throws -> Bool {
        let prefixedBytes = try ATCryptographyTools.extractPrefixedBytes(from: ATCryptographyTools.extractMultikey(from: did))

        guard ATCryptographyTools.hasPrefix(bytes: prefixedBytes, prefix: p256DIDPrefix) else {
            throw EllipticalCurveOperationsError.invalidEllipticalCurveDID(did: did)
        }

        let keyBytes = Array(prefixedBytes.dropFirst(p256DIDPrefix.count))
        return try await verifySignature(publicKey: keyBytes, data: data, signature: signature, options: options)
    }

    /// Verifies a p256 signature.
    ///
    /// - Parameters:
    ///   - publicKey: The public key in raw bytes.
    ///   - data: The original message that was signed.
    ///   - signature: The signature to verify.
    ///   - options: Options for signature verification. Optional. Defaults to `nil`.
    /// - Returns: `true` if the signature is valid, or `false` if not.
    ///
    /// - Throws: An error if signature verification fails.
    public static func verifySignature(publicKey: [UInt8], data: [UInt8], signature: [UInt8], options: VerifyOptions? = nil) async throws -> Bool {
        let policy = ECDSASignatureHelpers.VerificationPolicy(options: options)

        guard let preparedSignature = try ECDSASignatureHelpers.prepareForVerification(
            signature,
            curve: .p256,
            policy: policy,
            decodeDER: decodeDERSignature
        ) else {
            return false
        }

        let uncompressedPublicKey: P256.Signing.PublicKey

        if #available(iOS 16, tvOS 16, *) {
            guard let key = try? P256.Signing.PublicKey(compressedRepresentation: publicKey) else {
                throw EllipticalCurveOperationsError.invalidPublicKey
            }

            uncompressedPublicKey = key
        } else {
            guard let key = try? CompressedP256.decompress(Data(publicKey)) else {
                throw EllipticalCurveOperationsError.invalidPublicKey
            }

            uncompressedPublicKey = key
        }

        guard let parsedSignature = try? P256.Signing.ECDSASignature(rawRepresentation: Data(preparedSignature)) else {
            return false
        }

        return uncompressedPublicKey.isValidSignature(parsedSignature, for: Data(data))
    }

    /// Checks if a signature is in compact format.
    ///
    /// - Parameter signature: The signature to check.
    /// - Returns: `true` if the signature is in compact format, otherwise `false`.
    public static func isCompactFormat(_ signature: [UInt8]) -> Bool {
        return ECDSASignatureHelpers.normalize(signature, curve: .p256) != nil
    }

    // MARK: - With SessionToken

    /// Verifies a DID-based signature from a session token.
    ///
    /// A ``SessionToken`` instance must be created before calling this method. The reason for this instead
    /// of the method itself having to call the method is to help in ensuring the session token was
    /// actually used.
    ///
    /// - Parameters:
    ///   - did: The DID of the signer.
    ///   - data: The original message that was signed.
    ///   - sessionToken: The session token containing the signature to verify.
    ///   - options: Optional verification settings. Optional. Defaults to `nil`.
    /// - Returns: `true` if the signature is valid, otherwise `false`.
    ///
    /// - Throws: An error if the DID is not a valid p256 `did:key`.
    public static func verifyDIDSignature(did: String, data: [UInt8], sessionToken: SessionToken, options: VerifyOptions? = nil) async throws -> Bool {
        let jwt = sessionToken

        guard let signature = jwt.signature else {
            throw SignatureVerificationError.invalidEncoding(reason: "No valid signature found in the provided session token.")
        }

        return try await P256Operations.verifyDIDSignature(did: did, data: data, signature: [UInt8](signature), options: options)
    }

    /// Verifies a p256 signature from a session token.
    ///
    /// A ``SessionToken`` instance must be created before calling this method. The reason for this instead
    /// of the method itself having to call the method is to help in ensuring the session token was
    /// actually used.
    ///
    /// - Parameters:
    ///   - publicKey: The public key in raw bytes.
    ///   - data: The original message that was signed.
    ///   - sessionToken: The session token containing the signature to verify.
    ///   - options: Options for signature verification. Optional. Defaults to `nil`.
    /// - Returns: `true` if the signature is valid, or `false` if not.
    ///
    /// - Throws: An error if signature verification fails.
    public static func verifySignature(publicKey: [UInt8], data: [UInt8], sessionToken: SessionToken, options: VerifyOptions? = nil) async throws -> Bool {
        let jwt = sessionToken

        guard let signature = jwt.signature else {
            throw SignatureVerificationError.invalidEncoding(reason: "No valid signature found in the provided session token.")
        }

        return try await P256Operations.verifySignature(publicKey: publicKey, data: data, signature: [UInt8](signature), options: options)
    }

    /// Decodes a DER signature into its compact representation.
    ///
    /// - Parameter signature: The byte representation of the DER-encoded signature.
    /// - Returns: The outcome of decoding a DER signature.
    private static func decodeDERSignature(
        _ signature: [UInt8]
    ) -> ECDSASignatureHelpers.DERDecodingResult {
        // Reject lengths outside the possible range of
        // canonical P-256 DER signatures.
        guard (8...72).contains(signature.count) else {
            return .notDER
        }

        do {
            // Delegate DER decoding entirely to Swift Crypto.
            let parsedSignature = try P256.Signing.ECDSASignature(
                derRepresentation: Data(signature)
            )

            // Ensure the original representation is canonical DER.
            guard parsedSignature.derRepresentation == Data(signature) else {
                return .notDER
            }

            // Return the fixed-width compact representation.
            return .decoded(
                Array(parsedSignature.rawRepresentation)
            )
        } catch CryptoKitError.incorrectParameterSize {
            return .invalid
        } catch {
            return .notDER
        }
    }
}
