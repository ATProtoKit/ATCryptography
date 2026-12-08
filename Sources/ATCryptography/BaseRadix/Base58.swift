//
//  Base58.swift
//  ATCryptography
//
//  Created by Christopher Jr Riley on 2025-03-05.
//

import Foundation

/// Represents a Base58 encoding alphabet.
///
/// This structure provides a way to define custom Base58 alphabets and includes
/// a default Base58 encoding alphabet for use in the AT Protocol (called "base58btc").
///
/// - Note: This is in no way being used for cryptocurrency, in spite of using the
/// Bitcoin-styled alphabet.
public struct Base58Alphabet: Sendable {

    /// The default Base58 alphabet.
    public static let `default` = Base58Alphabet("123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz")

    /// An array representing the encoding character set.
    public let encode: [UInt8]

    /// An array used for decoding Base58 characters back into their index values.
    public let decode: [UInt8]

    /// Creates an instance of `Base58Alphabet` using a validated character set.
    ///
    /// - Parameter alphabet: A string containing exactly 58 unique ASCII characters.
    private init(_ alphabet: String) {
        let bytes = Array(alphabet.utf8)

        // Initialize the decoding lookup table.
        // 0xFF represents an unsupported character.
        var lookup = [UInt8](repeating: 0xFF, count: 128)

        // Associate each ASCII character with its Base58 digit.
        for (index, byte) in bytes.enumerated() {
            lookup[Int(byte)] = UInt8(index)
        }

        // Assign the immutable lookup tables.
        self.encode = bytes
        self.decode = lookup
    }

    /// Creates a custom Base58 alphabet.
    ///
    /// - Note: The alphabet _must_ contain exactly 58 unique ASCII characters.
    ///
    /// - Parameter alphabet: A string representing the custom alphabet.
    /// - Returns: A `Base58Alphabet` instance.
    /// - Throws: `Base58Error.invalidNumberOfCharacters` if the length is not 58.
    ///           `Base58Error.invalidCharacter` if a non-ASCII character is present.
    ///           `Base58Error.duplicateCharacter` if duplicate characters exist.
    public static func create(alphabet: String) throws -> Base58Alphabet {
        // Require exactly 58 characters.
        guard alphabet.count == 58 else {
            throw Base58Error.invalidNumberOfCharacters
        }

        var seenCharacters = Set<Character>()

        for character in alphabet {
            // Ensure each character occupies exactly one ASCII byte.
            guard character.isASCII, character.utf8.count == 1 else {
                throw Base58Error.invalidCharacter(character: character)
            }

            // Ensure every alphabet character is unique.
            guard seenCharacters.insert(character).inserted else {
                throw Base58Error.duplicateCharacter(character: character)
            }
        }

        // Construct the alphabet only after successful validation.
        return Base58Alphabet(alphabet)
    }
}

/// Provides Base58 encoding and decoding functionalities.
public struct Base58 {

    /// The radix used for Base58-encoded digits.
    private static let base58Radix: UInt16 = 58

    /// The radix used for binary byte representations.
    private static let binaryRadix: UInt16 = 256

    /// The maximum permitted length of a Base58-encoded string.
    ///
    /// Applies to both encoding and decoding operations.
    ///
    /// - SeeAlso: [@atproto/crypto](https://github.com/bluesky-social/atproto/blob/7efcd999fe8fa2df447cc771b63c48c03a5e017d/packages/crypto/src/utils.ts)
    private static let maximumEncodedLength: Int = 128

    /// Encodes binary data into a Base58-encoded string.
    ///
    /// - Parameters:
    ///   - data: The input data to encode.
    ///   - alphabet: The Base58 alphabet to use. Defaults to `.default`.
    /// - Returns: A Base58-encoded string.
    ///
    /// - Throws: `Base58Error.outputTooLong` if the resulting Base58 representation exceeds the
    /// permitted length.
    public static func encode(_ data: Data, alphabet: Base58Alphabet = .default) throws -> String {
        // Reject inputs that cannot possibly fit within the maximum encoded length.
        guard data.count <= maximumEncodedLength else {
            throw Base58Error.outputTooLong(maximum: maximumEncodedLength)
        }

        // Count leading zero bytes so they can be preserved independently of numeric conversion.
        let leadingZeroes = data.prefix(while: {
            $0 == 0
        }).count

        // Convert the remaining bytes from base 256 to base 58.
        let digits = convertDigits(data.dropFirst(leadingZeroes), from: binaryRadix, to: base58Radix)

        // Ensure the complete representation fits within the limit.
        guard leadingZeroes + digits.count <= maximumEncodedLength else {
            throw Base58Error.outputTooLong(maximum: maximumEncodedLength)
        }

        // Represent each leading zero byte using the first character of the selected alphabet.
        var encoded = [UInt8](repeating: alphabet.encode[0], count: leadingZeroes)

        // Translate numeric Base58 digits into ASCII characters.
        encoded.append(contentsOf: digits.map {
                alphabet.encode[Int($0)]
            }
        )

        // Construct the final encoded string.
        return String(decoding: encoded, as: UTF8.self)
    }

    /// Decodes a Base58-encoded string back into binary data.
    ///
    /// - Parameters:
    ///   - string: The Base58-encoded input string.
    ///   - alphabet: The Base58 alphabet to use. Defaults to `.default`.
    /// - Returns: The decoded `Data`.
    /// - Throws: `Base58Error.inputTooLong` if the input exceeds
    ///   the permitted length, or `Base58Error.invalidCharacter`
    ///   if an invalid character is encountered.
    public static func decode(
        _ string: String,
        alphabet: Base58Alphabet = .default
    ) throws -> Data {
        // Delegate to the shared length-bounded decoder.
        return try decode(
            substring: string[...],
            alphabet: alphabet
        )
    }

    /// Decodes a Base58-encoded substring after validating its length.
    ///
    /// - Parameters:
    ///   - substring: The Base58-encoded input substring.
    ///   - alphabet: The Base58 alphabet to use. Defaults to `.default`.
    /// - Returns: The decoded `Data`.
    ///
    /// - Throws: `Base58Error.inputTooLong`, if the input exceeds the permitted length.\
    /// \
    /// `Base58Error.invalidCharacter`, if an invalid character is encountered.
    internal static func decode(
        substring: Substring,
        alphabet: Base58Alphabet = .default
    ) throws -> Data {
        // Examine at most one byte beyond the permitted length.
        let boundedLength = substring.utf8
            .prefix(maximumEncodedLength + 1)
            .count

        // Reject oversized inputs before performing base conversion.
        guard boundedLength <= maximumEncodedLength else {
            throw Base58Error.inputTooLong(maximum: maximumEncodedLength)
        }

        // Prepare an array for the numeric Base58 digits.
        var digits = [UInt8]()
        digits.reserveCapacity(boundedLength)

        // Validate and translate each encoded character.
        for byte in substring.utf8 {
            guard byte < 128, alphabet.decode[Int(byte)] != 0xFF else {
                throw Base58Error.invalidCharacter(character: Character(UnicodeScalar(byte)))
            }

            digits.append(alphabet.decode[Int(byte)])
        }

        // Count leading zero digits to preserve their
        // corresponding zero bytes.
        let leadingZeroes = digits.prefix(while: {
            $0 == 0
        }).count

        // Convert the remaining digits from base 58 to base 256.
        let bytes = convertDigits(digits.dropFirst(leadingZeroes), from: base58Radix, to: binaryRadix)
        var decoded = Data(repeating: 0, count: leadingZeroes)
        decoded.append(contentsOf: bytes)

        return decoded
    }

    /// Encodes data with a version byte and checksum using Base58Check encoding.
    ///
    /// - Parameters:
    ///   - data: The data to encode.
    ///   - version: The version byte to prepend.
    ///   - alphabet: The Base58 alphabet to use. Defaults to `.default`.
    /// - Returns: A Base58Check-encoded string.
    ///
    /// - Throws: `Base58Error.outputTooLong` if the resulting representation exceeds the permitted length.
    public static func encodeCheck(
        _ data: Data,
        version: UInt8,
        alphabet: Base58Alphabet = .default
    ) throws -> String {
        // Reserve space for the version byte and four-byte checksum.
        let overhead = 5

        // Reject inputs that cannot fit before constructing or hashing the complete payload.
        guard data.count <= maximumEncodedLength - overhead else {
            throw Base58Error.outputTooLong(maximum: maximumEncodedLength)
        }

        // Prepend the version byte.
        var payload = Data([version]) + data

        // Compute and append the existing four-byte checksum.
        let checksum = payload.checksum()
        payload.append(contentsOf: checksum)

        // Delegate encoding and final length validation to Base58.
        return try encode(payload, alphabet: alphabet)
    }

    /// Decodes a Base58Check-encoded string into its original data and version byte.
    ///
    /// - Parameters:
    ///   - string: The Base58Check-encoded input string.
    ///   - alphabet: The Base58 alphabet to use (defaults to the standard alphabet).
    /// - Returns: A tuple containing the version byte and the decoded data.
    ///
    /// - Throws: `Base58Error.invalidChecksum` if the checksum validation fails.
    public static func decodeCheck(_ string: String, alphabet: Base58Alphabet = .default) throws -> (version: UInt8, payload: Data) {
        let decoded = try decode(string, alphabet: alphabet)
        guard decoded.count > 4 else { throw Base58Error.invalidChecksum }

        let payload = decoded.dropLast(4)
        let checksum = decoded.suffix(4)

        if payload.checksum() != checksum {
            throw Base58Error.invalidChecksum
        }

        guard let version = payload.first else {
            throw Base58Error.invalidChecksum
        }

        return (version, payload.dropFirst())
    }

    /// Converts numeric digits from one radix to another.
    ///
    /// Input digits are supplied in most-significant-first order. The intermediate representation stores
    /// digits in least-significant-first order to simplify carry propagation.
    ///
    /// This implementation is intended for conversion between radix 58 and radix 256.
    ///
    /// - SeeAlso: [Bitcoin Core v28.0](https://github.com/bitcoin/bitcoin/blob/v28.0/src/base58.cpp)
    /// - SeeAlso: [base-x v4.0.0](https://github.com/cryptocoinjs/base-x/blob/v4.0.0/src/index.js)
    ///
    /// - Parameters:
    ///   - digits: The numeric digits to convert.
    ///   - sourceRadix: The radix of the input digits.
    ///   - destinationRadix: The radix of the resulting digits.
    /// - Returns: Converted digits in most-significant-first order.
    private static func convertDigits<Digits: Sequence>(
        _ digits: Digits,
        from sourceRadix: UInt16,
        to destinationRadix: UInt16
    ) -> [UInt8] where Digits.Element == UInt8 {
        // Store the converted digits in least-significant-first order.
        var converted = [UInt8]()

        // Process each source digit from most to least significant.
        for digit in digits {
            // Introduce the next source digit into the carry.
            var carry = UInt16(digit)

            // Multiply the existing value by the source radix and propagate the carry through its digits.
            for index in converted.indices {
                let value = UInt16(converted[index]) * sourceRadix + carry

                // Store the remainder in the destination radix.
                converted[index] = UInt8(value % destinationRadix)

                // Propagate the quotient to the next digit.
                carry = value / destinationRadix
            }

            // Append additional digits until the carry is exhausted.
            while carry > 0 {
                converted.append(UInt8(carry % destinationRadix))
                carry /= destinationRadix
            }
        }

        // Restore most-significant-first ordering.
        return Array(converted.reversed())
    }
}

/// An error type related to Base58.
public enum Base58Error: Error, LocalizedError {

    /// The alphabet must have exactly 58 characters.
    case invalidNumberOfCharacters

    /// There is an invalid character within the alphabet.
    ///
    /// - Parameter character: The character in question.
    case invalidCharacter(character: Character)

    /// There is a duplicate character in the alphabet.
    ///
    /// - Parameter character: The duplicate character.
    case duplicateCharacter(character: Character)

    /// There's an invalid checksum in the encoding.
    case invalidChecksum

    /// The Base58-encoded input exceeds the permitted length.
    ///
    /// - Parameter maximum: The maximum permitted number of Base58 characters.
    case inputTooLong(maximum: Int)

    /// The Base58-encoded output exceeds the permitted length.
    ///
    /// - Parameter maximum: The maximum permitted number of Base58 characters.
    case outputTooLong(maximum: Int)

    public var errorDescription: String? {
        switch self {
            case .invalidNumberOfCharacters:
                return "Alphabet must have exactly 58 characters."
            case .invalidCharacter(let character):
                return "Invalid Base58 character: \(character)."
            case .duplicateCharacter(let character):
                return "Duplicate Base58 character: \(character)."
            case .invalidChecksum:
                return "Invalid checksum in Base58Check encoding."
            case .inputTooLong(let maximum):
                return "Base58 input exceeds the maximum length of \(maximum) characters."
            case .outputTooLong(let maximum):
                return "Base58 output exceeds the maximum length of \(maximum) characters."
        }
    }
}
