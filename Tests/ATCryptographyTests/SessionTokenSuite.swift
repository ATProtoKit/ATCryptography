//
//  SessionTokenSuite.swift
//  ATCryptography
//
//  Created by Christopher Jr Riley on 2026-08-24.
//

import Foundation
import Testing
@testable import ATCryptography

@Suite
public struct `Session tokens` {

    @Test
    public func `Verifies a p256 session token`() async throws {
        let keypair = try P256Keypair.create()
        let token = try await self.makeToken(algorithm: keypair.jwtAlgorithm) { signingInput in
            return try await keypair.sign(message: signingInput)
        }

        let sessionToken = try await SessionToken(token, verifyingWith: keypair.did())

        #expect(sessionToken.header.algorithm == p256JWTAlgorithm)
        #expect(sessionToken.payload.issuer == "did:plc:alice")
    }

    @Test
    public func `Verifies a k256 session token`() async throws {
        let keypair = try K256Keypair.create()
        let token = try await self.makeToken(algorithm: keypair.jwtAlgorithm) { signingInput in
            return try await keypair.sign(message: signingInput)
        }

        let sessionToken = try await SessionToken(token, verifyingWith: keypair.did())

        #expect(sessionToken.header.algorithm == k256JWTAlgorithm)
        #expect(sessionToken.payload.audience == "did:web:service.example")
    }

    @Test
    public func `Rejects a token signed by an unrelated key`() async throws {
        let victimKeypair = try P256Keypair.create()
        let attackerKeypair = try P256Keypair.create()
        let forgedToken = try await self.makeToken(algorithm: attackerKeypair.jwtAlgorithm) { signingInput in
            return try await attackerKeypair.sign(message: signingInput)
        }

        await #expect(throws: SessionToken.SessionTokenError.self) {
            _ = try await SessionToken(forgedToken, verifyingWith: victimKeypair.did())
        }
    }

    @Test
    public func `Rejects a malformed signature`() async throws {
        let keypair = try P256Keypair.create()
        let token = try await self.makeToken(algorithm: keypair.jwtAlgorithm) { signingInput in
            return try await keypair.sign(message: signingInput)
        }
        let segments = token.split(separator: ".", omittingEmptySubsequences: false)
        let malformedToken = "\(segments[0]).\(segments[1]).AAAA"

        await #expect(throws: SessionToken.SessionTokenError.self) {
            _ = try await SessionToken(malformedToken, verifyingWith: keypair.did())
        }
    }

    @Test
    public func `Rejects a header algorithm that does not match the key`() async throws {
        let keypair = try P256Keypair.create()
        let token = try await self.makeToken(algorithm: k256JWTAlgorithm) { signingInput in
            return try await keypair.sign(message: signingInput)
        }

        await #expect(throws: SignatureVerificationError.self) {
            _ = try await SessionToken(token, verifyingWith: keypair.did())
        }
    }

    @Test
    public func `Rejects a missing signature`() async throws {
        let keypair = try P256Keypair.create()
        let unsignedToken = try await self.makeToken(algorithm: keypair.jwtAlgorithm) { _ in
            return [UInt8]()
        }
        let segments = unsignedToken.split(separator: ".", omittingEmptySubsequences: false)
        let tokenWithMissingSignature = "\(segments[0]).\(segments[1])."

        await #expect(throws: SessionToken.SessionTokenError.self) {
            _ = try await SessionToken(tokenWithMissingSignature, verifyingWith: keypair.did())
        }
    }

    public func makeToken(
        algorithm: String,
        signer: ([UInt8]) async throws -> [UInt8]
    ) async throws -> String {
        let header = "{\"typ\":\"JWT\",\"alg\":\"\(algorithm)\"}"
        let payload = "{\"iss\":\"did:plc:alice\",\"aud\":\"did:web:service.example\",\"exp\":4102444800,\"iat\":1720000000,\"scope\":\"com.atproto.access\"}"
        let headerSegment = Base64URL.encodeURL(Data(header.utf8))
        let payloadSegment = Base64URL.encodeURL(Data(payload.utf8))
        let signingInput = Array("\(headerSegment).\(payloadSegment)".utf8)
        let signature = try await signer(signingInput)
        let signatureSegment = Base64URL.encodeURL(Data(signature))

        return "\(headerSegment).\(payloadSegment).\(signatureSegment)"
    }
}
