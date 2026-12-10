//
//  K256Operations.swift
//  ATCryptography
//
//  Created by Christopher Jr Riley on 2025-03-07.
//

import Foundation
import P256K

/// A collection of cryptographic operations related to k256.
public struct K256Operations {

    /// Verifies a DID-based signature.
    ///
    /// - Parameters:
    ///   - did: The signer's `did:key` containing a compressed public key.
    ///   - data: The original message that was signed.
    ///   - signature: The signature to verify.
    ///   - options: Optional verification settings. Optional. Defaults to `nil`.
    /// - Returns: `true` if the signature is valid, otherwise `false`.
    ///
    /// - Throws: An error if the DID is not a valid k256 `did:key`.
    public static func verifyDIDSignature(did: String, data: [UInt8], signature: [UInt8], options: VerifyOptions? = nil) async throws -> Bool {
        let prefixedBytes = try ATCryptographyTools.extractPrefixedBytes(from: ATCryptographyTools.extractMultikey(from: did))

        guard ATCryptographyTools.hasPrefix(bytes: prefixedBytes, prefix: k256DIDPrefix) else {
            throw EllipticalCurveOperationsError.invalidEllipticalCurveDID(did: did)
        }

        let keyBytes = Array(prefixedBytes.dropFirst(k256DIDPrefix.count))
        return try verifySignature(
            publicKey: keyBytes,
            data: data,
            signature: signature,
            options: options,
            requiresCompressed: true
        )
    }

    /// Verifies a k256 signature.
    ///
    /// - Parameters:
    ///   - publicKey: A compressed 33-byte or uncompressed 65-byte public key.
    ///   - data: The original message that was signed.
    ///   - signature: The signature to verify.
    ///   - options: Options for signature verification. Optional. Defaults to `nil`.
    /// - Returns: `true` if the signature is valid, or `false` if not.
    ///
    /// - Throws: An error if signature verification fails.
    public static func verifySignature(publicKey: [UInt8], data: [UInt8], signature: [UInt8], options: VerifyOptions? = nil) async throws -> Bool {
        return try verifySignature(
            publicKey: publicKey,
            data: data,
            signature: signature,
            options: options,
            requiresCompressed: false
        )
    }

    /// Checks if a signature is in compact format.
    ///
    /// - Parameter signature: The signature to check.
    /// - Returns: `true` if the signature is in compact format, otherwise `false`.
    public static func isCompactFormat(_ signature: [UInt8]) -> Bool {
        return ECDSASignatureHelpers.normalize(signature, curve: .k256) != nil
    }

    /// Verifies a k256 signature using the required public key representation.
    ///
    /// - Parameters:
    ///   - publicKey: The public key used for verification.
    ///   - data: The original message that was signed.
    ///   - signature: The signature to verify.
    ///   - options: Optional signature verification settings.
    ///   - requiresCompressed: Whether the public key must be compressed.
    /// - Returns: `true` if the signature is valid, or `false` if not.
    ///
    /// - Throws: An error if signature verification fails.
    private static func verifySignature(
        publicKey: [UInt8],
        data: [UInt8],
        signature: [UInt8],
        options: VerifyOptions?,
        requiresCompressed: Bool
    ) throws -> Bool {
        // Determine the signature verification policy.
        let policy = ECDSASignatureHelpers.VerificationPolicy(options: options)

        // Prepare the signature according to the verification policy.
        guard let preparedSignature = try ECDSASignatureHelpers.prepareForVerification(
            signature,
            curve: .k256,
            policy: policy,
            decodeDER: decodeDERSignature
        ) else {
            return false
        }

        guard let decodedPublicKey = try? K256Encoding.decodePublicKey(publicKey, requiresCompressed: requiresCompressed) else {
            throw EllipticalCurveOperationsError.invalidPublicKey
        }

        guard let parsedSignature = try? P256K.Signing.ECDSASignature(compactRepresentation: Data(preparedSignature)) else {
            return false
        }

        return decodedPublicKey.isValidSignature(parsedSignature, for: Data(data))
    }

    // MARK: - With SessionToken

    /// Verifies a DID-based signature from a session token.
    ///
    /// A ``SessionToken`` instance must be created before calling this method. The reason for this instead
    /// of the method itself having to call the method is to help in ensuring the session token was
    /// actually used.
    ///
    /// - Parameters:
    ///   - did: The signer's `did:key` containing a compressed public key.
    ///   - data: The original message that was signed.
    ///   - sessionToken: The session token containing the signature to verify.
    ///   - options: Optional verification settings. Optional. Defaults to `nil`.
    /// - Returns: `true` if the signature is valid, otherwise `false`.
    ///
    /// - Throws: An error if the DID is not a valid k256 `did:key`.
    public static func verifyDIDSignature(did: String, data: [UInt8], sessionToken: SessionToken, options: VerifyOptions? = nil) async throws -> Bool {
        let jwt = sessionToken

        guard let signature = jwt.signature else {
            throw SignatureVerificationError.invalidEncoding(reason: "No valid signature found in the provided session token.")
        }

        return try await verifyDIDSignature(did: did, data: data, signature: [UInt8](signature), options: options)
    }

    /// Verifies a k256 signature from a session token.
    ///
    /// A ``SessionToken`` instance must be created before calling this method. The reason for this instead
    /// of the method itself having to call the method is to help in ensuring the session token was
    /// actually used.
    ///
    /// - Parameters:
    ///   - publicKey: A compressed 33-byte or uncompressed 65-byte public key.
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

        return try await K256Operations.verifySignature(publicKey: publicKey, data: data, signature: [UInt8](signature), options: options)
    }

    /// Decodes a DER signature into its compact representation.
    ///
    /// - Parameter signature: The DER-encoded signature.
    /// - Returns: The result of decoding the signature.
    private static func decodeDERSignature(
        _ signature: [UInt8]
    ) -> ECDSASignatureHelpers.DERDecodingResult {
        // Reject lengths outside the possible range of
        // canonical, valid K-256 DER signatures.
        guard (8...72).contains(signature.count) else {
            return .notDER
        }

        // Delegate DER parsing to P256K.
        guard let parsedSignature = try? P256K.Signing.ECDSASignature(
            derRepresentation: Data(signature)
        ) else {
            return .notDER
        }

        // Ensure the decoded signature retains its original canonical DER representation.
        let derRepresentation = parsedSignature.derRepresentation

        guard derRepresentation == Data(signature) else {
            return .invalid
        }

        // Obtain the fixed-width compact representation.
        let compactRepresentation = parsedSignature.compactRepresentation

        return .decoded(Array(compactRepresentation))
    }
}
