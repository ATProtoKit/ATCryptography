//
//  ATCryptographyTestHelpers.swift
//  ATCryptography
//
//  Created by Christopher Jr Riley on 2025-03-14.
//

import Foundation
import Testing
@testable import ATCryptography

internal struct SignatureHelpers: Sendable {

    enum TestVectorEnum {
        public static var signatureVectors: [TestVector] {
            return [
                TestVector(
                    algorithm: "ES256",
                    publicDIDKey: "did:key:zDnaembgSGUhZULN2Caob4HLJPaxBh92N7rtH21TErzqf8HQo",
                    publicMultibaseKey: "zxdM8dSstjrpZaRUwBmDvjGXweKuEMVN95A9oJBFjkWMh",
                    base64Message: "oWVoZWxsb2V3b3JsZA",
                    base64Signature: "2vZNsG3UKvvO/CDlrdvyZRISOFylinBh0Jupc6KcWoJWExHptCfduPleDbG3rko3YZnn9Lw0IjpixVmexJDegg",
                    isSignatureValid: true,
                    tags: []
                ),
                TestVector(
                    algorithm: "ES256K",
                    publicDIDKey: "did:key:zQ3shqwJEJyMBsBXCWyCBpUBMqxcon9oHB7mCvx4sSpMdLJwc",
                    publicMultibaseKey: "z25z9DTpsiYYJKGsWmSPJK2NFN8PcJtZig12K59UgW7q5t",
                    base64Message: "oWVoZWxsb2V3b3JsZA",
                    base64Signature: "5WpdIuEUUfVUYaozsi8G0B3cWO09cgZbIIwg1t2YKdUn/FEznOndsz/qgiYb89zwxYCbB71f7yQK5Lr7NasfoA",
                    isSignatureValid: true,
                    tags: []
                ),
                TestVector(
                    algorithm: "ES256",
                    publicDIDKey: "did:key:zDnaembgSGUhZULN2Caob4HLJPaxBh92N7rtH21TErzqf8HQo",
                    publicMultibaseKey: "zxdM8dSstjrpZaRUwBmDvjGXweKuEMVN95A9oJBFjkWMh",
                    base64Message: "oWVoZWxsb2V3b3JsZA",
                    base64Signature: "2vZNsG3UKvvO/CDlrdvyZRISOFylinBh0Jupc6KcWoKp7O4VS9giSAah8k5IUbXIW00SuOrjfEqQ9HEkN9JGzw",
                    isSignatureValid: false,
                    tags: ["high-s"]
                ),
                TestVector(
                    algorithm: "ES256K",
                    publicDIDKey: "did:key:zQ3shqwJEJyMBsBXCWyCBpUBMqxcon9oHB7mCvx4sSpMdLJwc",
                    publicMultibaseKey: "z25z9DTpsiYYJKGsWmSPJK2NFN8PcJtZig12K59UgW7q5t",
                    base64Message: "oWVoZWxsb2V3b3JsZA",
                    base64Signature: "5WpdIuEUUfVUYaozsi8G0B3cWO09cgZbIIwg1t2YKdXYA67MYxYiTMAVfdnkDCMN9S5B3vHosRe07aORmoshoQ",
                    isSignatureValid: false,
                    tags: ["high-s"]
                ),
                TestVector(
                    algorithm: "ES256",
                    publicDIDKey: "did:key:zDnaeT6hL2RnTdUhAPLij1QBkhYZnmuKyM7puQLW1tkF4Zkt8",
                    publicMultibaseKey: "ze8N2PPxnu19hmBQ58t5P3E9Yj6CqakJmTVCaKvf9Byq2",
                    base64Message: "oWVoZWxsb2V3b3JsZA",
                    base64Signature: "MEQCIFxYelWJ9lNcAVt+jK0y/T+DC/X4ohFZ+m8f9SEItkY1AiACX7eXz5sgtaRrz/SdPR8kprnbHMQVde0T2R8yOTBweA",
                    isSignatureValid: false,
                    tags: ["der-encoded"]
                ),
                TestVector(
                    algorithm: "ES256K",
                    publicDIDKey: "did:key:zQ3shnriYMXc8wvkbJqfNWh5GXn2bVAeqTC92YuNbek4npqGF",
                    publicMultibaseKey: "z22uZXWP8fdHXi4jyx8cCDiBf9qQTsAe6VcycoMQPfcMQX",
                    base64Message: "oWVoZWxsb2V3b3JsZA",
                    base64Signature: "MEUCIQCWumUqJqOCqInXF7AzhIRg2MhwRz2rWZcOEsOjPmNItgIgXJH7RnqfYY6M0eg33wU0sFYDlprwdOcpRn78Sz5ePgk",
                    isSignatureValid: false,
                    tags: ["der-encoded"]
                )
            ]
        }
    }

    internal struct TestVector: CustomTestStringConvertible {

        internal var testDescription: String {
            // Rename the algorithm name.
            let algorithmName: String

            switch algorithm {
                case "ES256":
                    algorithmName = "p256"
                case "ES256K":
                    algorithmName = "k256"
                default:
                    algorithmName = "Other"
            }

            // Identifies DER-encoded signatures.
            if tags.contains("der-encoded") {
                return "\(algorithmName) (DER)"
            }

            // Identify high-S signatures.
            if tags.contains("high-s") {
                return "\(algorithmName) (High-S)"
            }

            // Identify standard low-S signatures.
            return "\(algorithmName) (Low-S)"
        }

        public let algorithm: String
        public let publicDIDKey: String
        public let publicMultibaseKey: String
        public let base64Message: String
        public let base64Signature: String
        public let isSignatureValid: Bool
        public let tags: [String]
    }

    internal static func decodeBase64Fixture(_ value: String) throws -> Data {
        // Calculate how many extra bytes are needed to make the UTF-8 byte length of `value` (multiple of 4).
        let paddingCount = (4 - value.utf8.count % 4) % 4

        let paddedValue = value + String(
            repeating: "=",
            count: paddingCount
        )

        let decodedValue = Data(base64Encoded: paddedValue)
        return try #require(decodedValue)
    }

    internal enum VerificationPolicyCase: CaseIterable, Sendable, CustomTestStringConvertible {

        internal var testDescription: String {
            switch self {
                case .defaultStrict:
                    return "Default Strict"
                case .strictCompact:
                    return "Strict Compact"
                case .permissiveAutomatic:
                    return "Permissive Automatic"
                case .permissiveCompact:
                    return "Permissive Compact"
                case .strictDER:
                    return "Strict DER"
                case .permissiveDER:
                    return "Permissive DER"
            }
        }

        case defaultStrict

        case strictCompact

        case permissiveAutomatic

        case permissiveCompact

        case strictDER

        case permissiveDER

        internal var options: VerifyOptions? {
            switch self {
                case .defaultStrict:
                    return nil
                case .strictCompact:
                    return VerifyOptions(areMalleableSignaturesAllowed: false, format: .compact)
                case .permissiveAutomatic:
                    return VerifyOptions(areMalleableSignaturesAllowed: true)
                case .permissiveCompact:
                    return VerifyOptions(areMalleableSignaturesAllowed: true, format: .compact)
                case .strictDER:
                    return VerifyOptions(areMalleableSignaturesAllowed: false, format: .der)
                case .permissiveDER:
                    return VerifyOptions(areMalleableSignaturesAllowed: true, format: .der)
            }
        }

        internal func expectedValidity(for vector: TestVector) -> Bool {
            // Identify the fixture's signature characteristics.
            let isHighS = vector.tags.contains("high-s")
            let isDER = vector.tags.contains("der-encoded")

            // Define the expected behaviour independently of ATCryptography's production implementation.
            switch self {
                case .defaultStrict, .strictCompact:
                    return vector.isSignatureValid
                case .permissiveAutomatic:
                    return vector.isSignatureValid || isHighS || isDER
                case .permissiveCompact:
                    return vector.isSignatureValid || isHighS
                case .strictDER, .permissiveDER:
                    return isDER
            }
        }

        internal func allowsFormatError(for vector: TestVector) -> Bool {
            switch self {
                case .defaultStrict, .strictCompact:
                    return vector.tags.contains("der-encoded")
                default:
                    return false
            }
        }
    }
}
