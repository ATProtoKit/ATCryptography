//
//  KeyCompressionSuite.swift
//  ATCryptography
//
//  Created by Christopher Jr Riley on 2025-03-11.
//

import Foundation
import Testing
@testable import ATCryptography

@Suite
struct `Public Key Compression` {

    @Suite
    struct `k256 Compression` {

        @Test
        func `Compresses a k256 keypair to its appropriate length, then to its original length`() throws {
            var keyBytes: [UInt8] = []
            var compressedKeys: [UInt8] = []

            let keypair = try K256Keypair.create()
            let parsedDIDKey = try DIDKey.parseDIDKey(keypair.did())
            keyBytes = parsedDIDKey.keyBytes

            compressedKeys = try K256Encoding.compress(publicKey: keyBytes)

            try #require(compressedKeys.count == 33,
                         "The compressed public key should have 33 bytes.")

            let decompressedKeys = try K256Encoding.decompress(publicKey: compressedKeys)

            #expect(decompressedKeys.count == 65,
                    "The decompressed public key should have 65 bytes.")

            // Verify that compression and decompression preserve the original public key.
            #expect(decompressedKeys == keyBytes,
                    "The decompressed public key must match the original public key.")
        }

        @Test
        func `Creates, compresses, and decompresses 100 k256 keypairs to make sure the compression works consistently`() throws {
            var publicKeys: [[UInt8]] = []
            var compressedKeys: [[UInt8]] = []
            var decompressedKeys: [[UInt8]] = []

            for _ in 1...100 {
                let keypair = try K256Keypair.create()
                let parsedDIDKey = try DIDKey.parseDIDKey(keypair.did())
                publicKeys.append(parsedDIDKey.keyBytes)
            }

            compressedKeys = try publicKeys.map { try K256Encoding.compress(publicKey: $0) }
            decompressedKeys = try compressedKeys.map { try K256Encoding.decompress(publicKey: $0) }

            #expect(publicKeys == decompressedKeys, "The decompressed k256 public keys must match the original ones.")
        }
    }

    @Suite
    struct `p256 Compression` {

        @Test
        func `Compresses a p256 keypair to its appropriate length, then to its original length`() throws {
            var keyBytes: [UInt8] = []
            var compressedKeys: [UInt8] = []

            let keypair = try P256Keypair.create()
            let parsedDIDKey = try DIDKey.parseDIDKey(keypair.did())
            keyBytes = parsedDIDKey.keyBytes

            compressedKeys = try P256Encoding.compress(publicKey: keyBytes)

            try #require(compressedKeys.count == 33,
                         "The compressed public key should have 33 bytes.")

            let decompressedKeys = try P256Encoding.decompress(publicKey: compressedKeys)

            #expect(decompressedKeys.count == 65,
                    "The decompressed public key should have 65 bytes.")

            // Verify that compression and decompression preserve the original public key.
            #expect(decompressedKeys == keyBytes,
                    "The decompressed public key must match the original public key.")
        }

        @Test
        func `Creates, compresses, and decompresses 100 p256 keypairs to make sure the compression works consistently`() throws {
            var publicKeys: [[UInt8]] = []
            var compressedKeys: [[UInt8]] = []
            var decompressedKeys: [[UInt8]] = []

            for _ in 1...100 {
                let keypair = try P256Keypair.create()
                let parsedKey = try DIDKey.parseDIDKey(keypair.did())
                publicKeys.append(parsedKey.keyBytes)
            }

            compressedKeys = try publicKeys.map { try P256Encoding.compress(publicKey: $0) }
            decompressedKeys = try compressedKeys.map { try P256Encoding.decompress(publicKey: $0) }

            #expect(publicKeys == decompressedKeys, "The decompressed p256 public keys must match the original ones.")
        }
    }
}

