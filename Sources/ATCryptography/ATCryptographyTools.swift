//
//  ATCryptographyTools.swift
//  ATCryptography
//
//  Created by Christopher Jr Riley on 2025-03-05.
//

import Foundation

/// Utility methods for handling DIDs, multikeys, and byte arrays in the AT Protocol.
public struct ATCryptographyTools {

    /// The maximum permitted length of a Base58-encoded public key, excluding the multibase prefix.
    ///
    /// This limit prevents excessively large public keys from being passed to the Base58 decoder.
    ///
    /// - SeeAlso: [@atproto/crypto](https://github.com/bluesky-social/atproto/blob/7efcd999fe8fa2df447cc771b63c48c03a5e017d/packages/crypto/src/utils.ts)
    private static let maximumBase58KeyLength: Int = 128

    /// Extracts the multikey portion from a DID string.
    ///
    /// - Parameter did: The DID string, which must start with the `did:key:` prefix.
    /// - Returns: The extracted multikey string.
    ///
    /// - Throws: An error if the DID does not have the correct prefix.
    public static func extractMultikey(from did: String) throws -> String {
        guard did.hasPrefix(didKeyPrefix) else {
            throw ATCryptographyToolsError.invalidDIDPrefix(did: did)
        }

        return String(did.dropFirst(didKeyPrefix.count))
    }

    /// Extracts the byte array from a Base58-encoded multikey string.
    ///
    /// - Parameter multikey: The multikey string, which must start with the Base58 multibase prefix (`z`).
    /// - Returns: The extracted bytes as a `[UInt8]` array.
    ///
    /// - Throws: `ATCryptographyToolsError.invalidMultikeyPrefix`
    ///   if the multikey does not have the correct prefix.\
    ///   \
    ///   `ATCryptographyToolsError.base58KeyTooLong` if the key
    ///   exceeds the permitted length.\
    ///   \
    ///   A decoding failure error if decoding fails.
    public static func extractPrefixedBytes(from multikey: String) throws -> [UInt8] {
        guard multikey.hasPrefix(String(base58MultibasePrefix)) else {
            throw ATCryptographyToolsError.invalidMultikeyPrefix(multikey: multikey)
        }

        // Remove the multibase prefix without creating a standalone string.
        let base58Encoded = multikey.dropFirst()

        // Validate the key length before decoding the Base58 string.
        return try base58ToKeyBytes(base58Encoded)
    }

    /// Checks if a byte array has a specific prefix.
    ///
    /// - Parameters:
    ///   - bytes: The full byte array to check.
    ///   - prefix: The expected prefix as a byte array.
    /// - Returns: `true` if the `bytes` array starts with the given `prefix`, otherwise `false`.
    public static func hasPrefix(bytes: [UInt8], prefix: [UInt8]) -> Bool {
        guard bytes.count >= prefix.count else { return false }
        return Array(bytes.prefix(prefix.count)) == prefix
    }

    /// Decodes a Base58-encoded public key after validating its length.
    ///
    /// - Parameter string: The Base58-encoded public key, excluding the multibase prefix.
    /// - Returns: The decoded public key bytes.
    ///
    /// - Throws: `ATCryptographyToolsError.base58KeyTooLong` if the key exceeds the permitted length,
    /// or an error
    /// if Base58 decoding fails.
    internal static func base58ToKeyBytes(_ string: Substring) throws -> [UInt8] {
        // Examine at most one byte beyond the permitted length.
        let boundedLength = string.utf8
            .prefix(maximumBase58KeyLength + 1)
            .count

        // Reject oversized keys before performing Base58 decoding.
        guard boundedLength <= maximumBase58KeyLength else {
            throw ATCryptographyToolsError.base58KeyTooLong(maximum: maximumBase58KeyLength)
        }

        // Delegate decoding to the existing Base58 implementation.
        let decodedData = try Base58.decode(String(string))

        return [UInt8](decodedData)
    }
}
