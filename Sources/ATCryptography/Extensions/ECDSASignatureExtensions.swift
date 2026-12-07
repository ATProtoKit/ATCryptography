//
//  ECDSASignatureExtensions.swift
//  ATCryptography
//
//  Created by Christopher Jr Riley on 2025-03-08.
//

import Foundation
import Crypto
import secp256k1

extension P256.Signing.ECDSASignature {

    /// Returns the canonical low-S representation of the signature.
    ///
    /// - Returns: A normalized signature, or `nil` if normalization fails.
    public func normalizedForP256() -> P256.Signing.ECDSASignature? {
        // Validate and normalize the compact signature.
        guard let normalizedSignature = ECDSASignatureHelpers.normalize(
            Array(self.rawRepresentation),
            curve: .p256
        ) else {
            return nil
        }

        return try? P256.Signing.ECDSASignature(
            rawRepresentation: Data(normalizedSignature)
        )
    }
}

extension secp256k1.Signing.ECDSASignature {

    /// Returns the canonical low-S representation of the signature.
    ///
    /// - Returns: A normalized signature, or `nil` if normalization fails.
    public func normalizedForK256() -> secp256k1.Signing.ECDSASignature? {
        guard self.dataRepresentation.count == 64 else {
            return nil
        }

        guard let compactSignature = try? self.compactRepresentation else {
            return nil
        }

        guard let normalizedSignature = ECDSASignatureHelpers.normalize(
            Array(compactSignature),
            curve: .k256
        ) else {
            return nil
        }

        return try? secp256k1.Signing.ECDSASignature(
            compactRepresentation: Data(normalizedSignature)
        )
    }
}
