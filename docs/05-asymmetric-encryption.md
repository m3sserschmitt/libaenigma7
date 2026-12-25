# 5. Asymmetric encryption

**Abstract.** This chapter describes envelopes: data encrypted for the owner of an RSA public key.
It explains how an envelope is made, lists the functions and the size helpers, and gives the byte
layout of an envelope. It then describes how the private key is loaded, with its passphrase or with
the master passphrase, and when decryption fails. Envelopes are the building blocks of onions
(Chapter 7).

## 5.1 Overview

RSA can only encrypt a few hundred bytes, and slowly. An envelope therefore combines RSA with
AES-256-GCM, through OpenSSL's `EVP_Seal*` and `EVP_Open*` functions:

1. A random 32-byte AES key and a random 12-byte IV are created for each envelope.
2. The data is encrypted with AES-256-GCM, as in Chapter 4.
3. The AES key is encrypted with the recipient's RSA public key.

Only the holder of the matching private key can recover the AES key, and so the data. The library
does not set an RSA padding mode, so OpenSSL's default applies: PKCS #1 v1.5 (Chapter 12).

## 5.2 Functions

**Table 5.1:** Functions for asymmetric encryption.

| Function | Purpose |
|---|---|
| `CreateAsymmetricEncryptionContext(key)` | A context that makes envelopes for the PEM public key `key` |
| `CreateAsymmetricEncryptionContextFromFile(path)` | The same, with the key read from a PEM file |
| `CreateAsymmetricDecryptionContext(key, passphrase)` | A context that opens envelopes with the PEM private key `key` |
| `CreateAsymmetricDecryptionContextFromFile(path, passphrase)` | The same, with the key read from a PEM file |
| `Run(ctx, in, inLen, outLen)`, `RunEx(ctx, in, inLen)` | Make or open an envelope (Chapter 2) |
| `GetPKeySize(publicKey)` | Size `N` of the RSA key in bytes; `-1` for an invalid key |
| `GetEnvelopeSize(n, publicKey)` | Size of an envelope of `n` bytes of plaintext; `-1` for an invalid key or if the size would exceed `INT_MAX` |
| `GetOpenEnvelopeSize(n, publicKey)` | Size of the plaintext in an envelope of `n` bytes; negative if `n` is too small, `-1` for an invalid key or if `n` exceeds `INT_MAX` |

`passphrase` may be omitted from C++, and must be `NULL` from other languages when no passphrase is
given.

The library supports **RSA keys only**, for envelopes (this chapter) and for signatures (Chapter 6).
It does not check the type of a key, so the caller must make sure every key is RSA. A key of another
type that OpenSSL can read, such as an EC key, is accepted when the context is created, and then:

- making an envelope fails;
- signatures are produced, but their length often differs from what `GetSignedDataSize` returns,
  and `RunVerification` rejects most of them;
- `GetPKeySize`, `GetEnvelopeSize`, `GetOpenEnvelopeSize` and `GetSignedDataSize` return values that
  do not describe any output of the library.

## 5.3 Data format

**Listing 5.1:** Layout of an envelope for public key `pk` and plaintext `p`.

```text
k    = random AES-256 key                    |k|  = 32
iv   = random nonce                          |iv| = 12

E    = EK ‖ iv ‖ C ‖ T
EK   = RSA-encrypt(pk, k)                    |EK| = N
C    = AES-256-GCM-encrypt(k, iv, p)         |C|  = |p|
T    = GCM tag                               |T|  = 16

|E|  = N + 28 + |p|                          (GetEnvelopeSize)
|p|  = |E| - N - 28                          (GetOpenEnvelopeSize)

N    = size of the RSA key in bytes          (GetPKeySize: 256 for RSA-2048, 512 for RSA-4096)
```

`GetPKeySize`, `GetEnvelopeSize`, `GetOpenEnvelopeSize` and `GetSignedDataSize` take a **public**
key in PEM form, and return `-1` for a private key. They parse the PEM text on every call; a caller
that needs a size often should compute `N` once and keep it.

## 5.4 Loading the private key

The private key is in PEM form, as text or in a file. If it is encrypted, its passphrase comes from
one of two places:

**Table 5.2:** Where the passphrase of a private key comes from.

| `passphrase` argument | Linux | Android |
|---|---|---|
| Not `nullptr` | The argument is used. | The argument is used. |
| `nullptr` | The calling thread's master passphrase (Chapter 8). If the thread has none, loading fails. | Loading fails. |

An unencrypted private key loads in both cases. The library never asks for a passphrase on the
terminal.

An explicit `passphrase` is handed to OpenSSL, whose buffer holds 1 024 bytes. A longer passphrase is
not rejected by the library: a key in the traditional PEM format then fails to load, and a key in
PKCS #8 format is decrypted with only the first 1 024 bytes of the passphrase (P7). Master
passphrases are limited to 256 bytes and never truncated (Chapter 8).

Loading and decrypting a private key takes much longer than opening one envelope. Callers should
create the decryption context once, or at least on a thread that holds the master passphrase
(Section 3.4), and reuse it.

## 5.5 Usage

**Listing 5.2:** Making and opening an envelope.

```c++
CryptoContext *sealer = CreateAsymmetricEncryptionContext(publicKeyPem);
CryptoContext *opener = CreateAsymmetricDecryptionContext(privateKeyPem, "key passphrase");

int envelopeLen = -1;
const unsigned char *envelope = Run(sealer, data, dataLen, envelopeLen);

int plainLen = -1;
const unsigned char *plain = Run(opener, envelope, envelopeLen, plainLen);

FreeContext(sealer);
FreeContext(opener);
```

## 5.6 Failures

**Table 5.3:** When asymmetric encryption and decryption fail.

| Operation | Fails when |
|---|---|
| Creating a context | The key is not valid PEM; the file cannot be read; the private key's passphrase is wrong or missing; memory runs out |
| Making an envelope | No random key or IV can be generated; memory runs out |
| Opening an envelope | The input is shorter than `N + 28` bytes; the AES key cannot be decrypted (wrong private key); the tag does not match (the envelope was changed) |

As with symmetric decryption, unchecked plaintext is wiped and never returned.

## 5.7 Summary

An envelope encrypts data with a random AES-256-GCM key and wraps that key with the recipient's RSA
public key. Its layout is `EK ‖ iv ‖ ciphertext ‖ tag`, `N + 28` bytes longer than the plaintext,
where `N` is the RSA key size in bytes. The private key is loaded from PEM text or a file, with an
explicit passphrase or, on Linux, with the calling thread's master passphrase. Opening fails on
short input, a wrong key or any change to the envelope.
