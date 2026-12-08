//
//  ECDSASignatureHelpers.swift
//  ATCryptography
//
//  Created by Christopher Jr Riley on 2026-12-07.
//

import Foundation
import BigInt

internal struct ECDSASignatureHelpers {

    /// The order of the P-256 base point.
    ///
    /// - SeeAlso: [@noble/curves (version 1.7.0)](https://github.com/paulmillr/noble-curves/blob/1.7.0/src/p256.ts)
    internal static let p256Order = BigUInt(
        "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
        radix: 16
    )

    /// The order of the secp256k1 base point.
    ///
    /// - SeeAlso: [@noble/curves (version 1.7.0)](https://github.com/paulmillr/noble-curves/blob/1.7.0/src/secp256k1.ts)
    internal static let k256Order = BigUInt(
        "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141",
        radix: 16
    )

    /// The elliptic curves supported by the ECDSA signature helpers.
    internal enum Curve: Sendable {

        /// The p256 elliptic curve.
        case p256

        /// The k256 elliptic curve.
        case k256
    }

    /// The resolved policy for ECDSA signature verification.
    internal struct VerificationPolicy: Sendable {

        /// The permitted signature encodings.
        internal enum Encoding: Sendable, Equatable {

            /// Only compact signatures are permitted.
            case compact

            /// Only DER-encoded signatures are permitted.
            case der

            /// Both compact and DER-encoded signatures are permitted.
            case compactOrDER
        }

        /// Whether high-S signatures are permitted.
        internal let allowsMalleableSignatures: Bool

        /// The permitted signature encoding.
        internal let encoding: Encoding

        /// Resolves the supplied signature verification options.
        internal init(options: VerifyOptions?) {
            // Default to rejecting high-S signatures.
            self.allowsMalleableSignatures = options?.areMalleableSignaturesAllowed ?? false

            switch options?.format {
                case .compact:
                    self.encoding = .compact
                case .der:
                    self.encoding = .der
                case nil:
                    // Match the official TypeScript package's default encoding policy.
                    self.encoding = self.allowsMalleableSignatures
                                    ? .compactOrDER
                                    : .compact
            }
        }
    }

    /// Validates and normalizes a compact ECDSA signature into its low-S representation.
    ///
    /// - Parameters:
    ///   - signature: The 64-byte compact ECDSA signature.
    ///   - curve: The elliptic curve associated with the signature.
    /// - Returns: The normalized signature, or `nil` if invalid.
    internal static func normalize(
        _ signature: [UInt8],
        curve: Curve
    ) -> [UInt8]? {
        guard signature.count == 64 else { return nil }
        let curveOrder: BigUInt?

        switch curve {
            case .p256:
                curveOrder = p256Order
            case .k256:
                curveOrder = k256Order
        }

        guard let order = curveOrder else { return nil }

        let r = BigUInt(Data(signature.prefix(32)))
        let s = BigUInt(Data(signature.suffix(32)))
        guard r > 0, r < order, s > 0, s < order else { return nil }
        guard s > order / 2 else { return signature }

        let normalizedS = order - s
        let normalizedBytes = Array(normalizedS.serialize())
        guard normalizedBytes.count <= 32 else { return nil }

        let padding = [UInt8](repeating: 0, count: 32 - normalizedBytes.count)

        return Array(signature.prefix(32)) + padding + normalizedBytes
    }

    /// Validates and prepares a compact ECDSA signature for verification.
    ///
    /// - Parameters:
    ///   - signature: The 64-byte compact ECDSA signature.
    ///   - curve: The elliptic curve associated with the signature.
    ///   - allowMalleable: Whether high-S signatures are permitted.
    /// - Returns: A validated low-S signature, or `nil` if rejected.
    ///
    /// - Throws: An error if the signature format is invalid
    ///   during strict verification.
    internal static func prepareForVerification(
        _ signature: [UInt8],
        curve: Curve,
        allowMalleable: Bool = false
    ) throws -> [UInt8]? {
        guard signature.count == 64 else {
            if !allowMalleable {
                throw EllipticalCurveOperationsError.invalidSignatureFormat
            }

            return nil
        }

        guard let normalized = normalize(signature, curve: curve) else { return nil }
        guard allowMalleable || normalized == signature else { return nil }

        return normalized
    }

    /// Resolves the signature encoding and prepares it for verification.
    ///
    /// - Parameters:
    ///   - signature: The 64-byte compact ECDSA signature.
    ///   - curve: The elliptic curve associated with the signature.
    ///   - policy: The resolved policy for ECDSA signature verification.
    ///   - decodeDER: The outcome of decoding a DER signature.
    /// - Returns: A validated low-S signature, or `nil` if rejected.
    ///
    /// - Throws: An error if the signature format is invalid during strict verification.
    internal static func prepareForVerification(
        _ signature: [UInt8],
        curve: Curve,
        policy: VerificationPolicy,
        decodeDER: ([UInt8]) -> DERDecodingResult
    ) throws -> [UInt8]? {
        let compactSignature: [UInt8]

        // Resolve the signature's permitted encoding.
        switch policy.encoding {
            case .compact:
                compactSignature = signature
            case .der, .compactOrDER:
                switch decodeDER(signature) {
                    case .decoded(let decodedSignature):
                        compactSignature = decodedSignature
                    case .notDER:
                        // Only allow compact fallback when the
                        // resolved encoding policy permits it.
                        guard policy.encoding == .compactOrDER else { return nil }
                        compactSignature = signature

                    case .invalid:
                        return nil
                }
        }

        return try prepareForVerification(
            compactSignature,
            curve: curve,
            allowMalleable: policy.allowsMalleableSignatures
        )
    }

    /// Represents the outcome of decoding a DER signature.
    internal enum DERDecodingResult: Sendable {

        /// The successfully decoded compact representation.
        case decoded([UInt8])

        /// The input could not be decoded as DER.
        case notDER

        /// The DER representation contains unsupported scalar values.
        case invalid
    }
}
