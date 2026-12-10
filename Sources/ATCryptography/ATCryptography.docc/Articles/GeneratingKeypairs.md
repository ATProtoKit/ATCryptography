# Generating and Managing Keypairs

Learn how to use ATCryptography to create and manage keypairs, as well as signing and verifying signatures.

## Overview

The AT Protocol relies on cryptography for various parts of the protocol, from OAuth, to DAG-CBOR encoding. This article will show you how to use ATCryptography effectively and what to look out for.

### Key Generation

To create a keypair, you first use one of the two `struct`s available: ``K256Keypair`` (for k256) and ``P256Keypair`` (for p256). In Bluesky, while both can be used, it's recommended that you use the one for k256, as Bluesky uses this cryptography system by default. However, you are free to use whichever one you want, especially if you're building your own service on atproto.

**Generating a k256 keypair**

```swift
    do {
        // Generate a new k256 keypair.
        let keypair = try K256Keypair.create()

        // Obtain the compressed public key.
        let publicKey = keypair.publicKeyBytes()
        print(publicKey)
    } catch {
        print(error)
    }
```

**Generating a p256 keypair**

```swift
    do {
        // Generate a new p256 keypair.
        let keypair = try P256Keypair.create()

        // Obtain the compressed public key.
        let publicKey = keypair.publicKeyBytes()
        print(publicKey)
    } catch {
        print(error)
    }
```

Both ``K256Keypair/publicKeyBytes()`` and ``P256Keypair/publicKeyBytes()`` return a 33-byte compressed public key.

To obtain the corresponding 65-byte uncompressed public key, use ``K256Encoding/decompress(publicKey:)`` or ``P256Encoding/decompress(publicKey:)``.

Public keys obtained by parsing a `did:key` or multikey with ``DIDKey`` are returned in their uncompressed representation.

Both compressed and uncompressed public keys can be used for direct signature verification. The public key encoded within a `did:key` must be compressed.

### Importing And Exporting a Keypair

If you already received a keypair from an external source, or if you wish to send the keypair to an external source, you can easily import and export the keypairs. Please keep in mind of two things:
1. Make sure you know what cryptography system the keypair is in. Putting a mismatched keypair into the incorrect method can result in an error.
2. Before you export, make sure the ``K256Keypair/create(isExportable:)`` (k256)/``P256Keypair/create(isExportable:)`` (p256) method has `isExportable` to `true`, as it's set to `false` by default. You are unable to change this after the fact.

To import a keypair, use the ``K256Keypair/import(privateKey:isExportable:)`` (k256)/``P256Keypair/import(privateKey:isExportable:)`` (p256) method.


```swift
Task {
    do {
        // Obtain the existing private key bytes.
        let privateKey: [UInt8] = /* Your existing private key */

        // Import the private key into a P-256 keypair.
        let keypair = try P256Keypair.import(
            privateKey: privateKey,
            isExportable: true
        )
    } catch {
        throw error
    }
}
```

- Note: ``K256Keypair/import(privateKey:isExportable:)`` (k256)/``P256Keypair/import(privateKey:isExportable:)`` (p256) also includes the `isExportable` argument. Be sure to set it to `true` if you intend to export the keypair later on.

To export the keypair, use the ``K256Keypair/export()`` (k256)/ ``P256Keypair/export()`` (p256) method:

```swift
// Export the private key from an exportable keypair.
let exportedPrivateKey = try await keypair.export()
```

The method returns the private key as a 32-byte `[UInt8]` value.

### Signing a Message

Use ``K256Keypair/sign(message:)`` or ``P256Keypair/sign(message:)`` to sign a message using the corresponding private key.

Supply the original message as an array of bytes. The method returns a 64-byte compact signature.

```swift
    Task {
        do {
            // Generate a keypair using the selected elliptic curve.
            let keypair = try P256Keypair.create()

            // Prepare the original message.
            let message = Array("ATProtoKit".utf8)

            // Sign the message using the private key.
            let signature = try await keypair.sign(message: message)
            print(signature)
        } catch {
            print(error)
        }
    }
```

### Verifying a Signature

Obtain the signer's `did:key` using ``P256Keypair/did()`` or ``K256Keypair/did()``. Then use ``SignatureVerifier`` to verify the signature against the original message.

```swift
    Task {
        do {
            // Generate a keypair.
            let keypair = try P256Keypair.create()

            // Sign the original message.
            let message = Array("ATProtoKit".utf8)
            let signature = try await keypair.sign(message: message)

            // Obtain the public key as a did:key.
            let didKey = try keypair.did()

            // Verify the signature against the original message.
            let isSignatureValid = try await SignatureVerifier.verifySignature(
                didKey: didKey,
                data: message,
                signature: signature
            )

           if isSignatureValid {
               print("Signature is valid.")
           } else {
               print("Signature verification failed.")
           }
        } catch {
            print(error)
        }
    }
```

The same operations can be performed using ``K256Keypair`` instead
of ``P256Keypair``.

Signature verification returns `true` if the signature is valid or `false` if the signature is rejected. The method may also throw an error if the supplied inputs cannot be processed.

If verification fails, check the following:

- The public key corresponds to the private key used to sign the message.
- The signature and public key use the same elliptic curve.
- The message contains exactly the same bytes as the original signed message.
- The signature satisfies the supplied ``VerifyOptions``.

ATCryptography performs the hashing required for signing and signature verification. Supply the original message bytes rather than hashing the message beforehand.

A failed verification does not necessarily indicate malicious activity. However, an unverified signature must not be treated as valid.
