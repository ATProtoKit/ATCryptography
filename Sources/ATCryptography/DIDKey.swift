//
//  DIDKey.swift
//  ATCryptography
//
//  Created by Christopher Jr Riley on 2025-03-07.
//

import Foundation

/// A collection of utility methods for handling `did:key` operations.
public struct DIDKey {

    /// Parses a multikey string and returns the associated JWT algorithm and key bytes.
    ///
    /// - Parameter multikey: The multikey string to parse.
    /// - Returns: A `ParsedMultikey` containing the JWT algorithm and uncompressed public key.
    ///
    /// - Throws: `DIDKeyError.unsupportedKeyType` if the key type is not recognized, or an error if the
    /// multikey or public key is invalid.
    public static func parseMultikey(_ multikey: String) throws -> ParsedMultikey {
        let prefixedBytes = try ATCryptographyTools.extractPrefixedBytes(from: multikey)

        guard let pluginType = plugins.first(where: { ATCryptographyTools.hasPrefix(bytes: prefixedBytes, prefix: $0.prefix) }) else {
            throw DIDKeyError.unsupportedKeyType
        }

        let keyBytes = try pluginType.decompress(publicKey: Array(prefixedBytes.dropFirst(pluginType.prefix.count)))

        return ParsedMultikey(jwtAlgorithm: pluginType.jwtAlgorithm, keyBytes: keyBytes)
    }

    /// Formats a multikey string using a JWT algorithm and key bytes.
    ///
    /// - Parameters:
    ///   - jwtAlgorithm: The JWT algorithm associated with the key.
    ///   - keyBytes: A compressed or uncompressed public key.
    /// - Returns: A formatted multikey string.
    ///
    /// - Throws: `DIDKeyError.unsupportedKeyType` if the key type is not recognized, or an error if the
    /// public key cannot be encoded.
    public static func formatMultikey(jwtAlgorithm: String, keyBytes: [UInt8]) throws -> String {
        guard let plugin = plugins.first(where: { $0.jwtAlgorithm == jwtAlgorithm }) else {
            throw DIDKeyError.unsupportedKeyType
        }

        let prefixedBytes = plugin.prefix + (try plugin.compress(publicKey: keyBytes))

        return try String(base58MultibasePrefix) + Base58.encode(Data(prefixedBytes))
    }

    /// Parses a `did:key` string and returns the associated JWT algorithm and key bytes.
    ///
    /// - Parameter did: The `did:key` string to parse.
    /// - Returns: A `ParsedMultikey` containing the JWT algorithm and uncompressed public key.
    ///
    /// - Throws: An error if the `did:key` is malformed, the key type is unsupported, or the public key
    /// is invalid.
    public static func parseDIDKey(_ did: String) throws -> ParsedMultikey {
        let multikey = try ATCryptographyTools.extractMultikey(from: did)
        return try parseMultikey(multikey)
    }

    /// Formats a `did:key` string using a JWT algorithm and key bytes.
    ///
    /// - Parameters:
    ///   - jwtAlgorithm: The JWT algorithm associated with the key.
    ///   - keyBytes: A compressed or uncompressed public key.
    /// - Returns: A formatted `did:key` string.
    ///
    /// - Throws: `DIDKeyError.unsupportedKeyType` if the key type is not recognized, or an error if the
    /// public key cannot be encoded.
    public static func formatDIDKey(jwtAlgorithm: String, keyBytes: [UInt8]) throws -> String {
        return didKeyPrefix + (try formatMultikey(jwtAlgorithm: jwtAlgorithm, keyBytes: keyBytes))
    }

    /// Formats a DID verification method as a `did:key` string.
    ///
    /// The supported verification method types are `EcdsaSecp256r1VerificationKey2019`,
    /// `EcdsaSecp256k1VerificationKey2019`, and `Multikey`.
    ///
    /// - Parameters:
    ///   - type: The verification method type.
    ///   - publicKeyMultibase: The multibase-encoded public key associated with the verification method.
    /// - Returns: A formatted `did:key` string.
    ///
    /// - Throws: `DIDKeyError.unsupportedVerificationMethodType`
    /// if the verification method type is not supported, or an
    /// error if the public key cannot be decoded or formatted.
    public static func formatDIDVerificationMethod(
        type: String,
        publicKeyMultibase: String
    ) throws -> String {
        switch type {
            case "EcdsaSecp256r1VerificationKey2019":
                // Decode the p256 public key from its multibase representation.
                let keyBytes = try Multibase.multibaseToBytes(multibase: publicKeyMultibase)

                // Format the decoded public key as a did:key.
                return try formatDIDKey(jwtAlgorithm: p256JWTAlgorithm, keyBytes: keyBytes)
            case "EcdsaSecp256k1VerificationKey2019":
                // Decode the k256 public key from its multibase representation.
                let keyBytes = try Multibase.multibaseToBytes(multibase: publicKeyMultibase)

                // Format the decoded public key as a did:key.
                return try formatDIDKey(jwtAlgorithm: k256JWTAlgorithm, keyBytes: keyBytes)
            case "Multikey":
                // Parse the Multikey to determine its JWT algorithm and public key.
                let parsedMultikey = try parseMultikey(publicKeyMultibase)

                // Format the parsed public key as a did:key.
                return try formatDIDKey(jwtAlgorithm: parsedMultikey.jwtAlgorithm, keyBytes: parsedMultikey.keyBytes)
            default:
                // Reject unsupported verification method types.
                throw DIDKeyError.unsupportedVerificationMethodType(type: type)
        }
    }
}

/// Represents a parsed multikey, containing its JWT algorithm and public key.
public struct ParsedMultikey {

    /// The JSON Web Token (JWT) algorithm associated with the key.
    public let jwtAlgorithm: String

    /// The uncompressed public key.
    public let keyBytes: [UInt8]
}
