# 4. Symmetric encryption

**Abstract.** This chapter describes encryption with a 32-byte key. It lists the functions,
gives the byte layout of the output, shows how it is used and describes when decryption fails. The
same algorithm, AES-256-GCM, is also used inside envelopes (Chapter 5).

## 4.1 Overview

Symmetric encryption uses AES-256 in Galois/Counter Mode (GCM). GCM both encrypts the data and
computes a 16-byte *tag* over it. Decryption recomputes the tag and fails if the data was changed,
so a caller never receives altered plaintext.

Every encryption uses a new random 12-byte nonce (the *IV*), taken from OpenSSL's random generator
(`RAND_bytes`). If no random IV can be obtained, encryption fails; the library never encrypts with a
missing IV. A repeated IV under the same key would break GCM. With random 12-byte IVs a repeat is
very unlikely but not impossible, so a key should encrypt no more than about 2^32 messages, the
usual limit for random GCM nonces. No additional authenticated data is used.

## 4.2 Functions

**Table 4.1:** Functions for symmetric encryption.

| Function | Purpose |
|---|---|
| `CreateSymmetricEncryptionContext(key)` | A context that encrypts with `key` |
| `CreateSymmetricDecryptionContext(key)` | A context that decrypts with `key` |
| `Run(ctx, in, inLen, outLen)` | Encrypts or decrypts `inLen` bytes of `in`; returns the output and its length |
| `RunEx(ctx, in, inLen)` | As `Run`, returning an `EncrypterResult` (C++ only) |
| `GetAesGcmCiphertextSize(n)` | Size of the output for `n` bytes of plaintext; `-1` if it would exceed `INT_MAX` |
| `GetAesGcmPlaintextSize(n)` | Size of the plaintext in `n` bytes of output; negative if `n` is too small, `-1` if `n` exceeds `INT_MAX` |
| `GetSymmetricKeySize()` | 32, the size of a key (7.2) |
| `GetAesGcmIvSize()`, `GetAesGcmTagSize()` | 12 and 16, the sizes of the IV and the tag (7.2) |

`key` points to exactly 32 raw bytes. It is not text and not a passphrase. The library copies the
32 bytes into the context, and wipes its copy when the context is freed. The caller should create
the key with a cryptographic random generator, such as `RAND_bytes`.

## 4.3 Data format

**Listing 4.1:** Layout of the output for key `k` and plaintext `p`.

```text
out  = iv ‖ C ‖ T
iv   = random nonce                          |iv| = 12
C    = AES-256-GCM-encrypt(k, iv, p)         |C|  = |p|
T    = GCM tag                               |T|  = 16

|out| = |p| + 28                             (GetAesGcmCiphertextSize)
|p|   = |out| - 28                           (GetAesGcmPlaintextSize)
```

The plaintext may be empty; the output is then 28 bytes long.

## 4.4 Usage

**Listing 4.2:** Encrypting and decrypting a message.

```c++
unsigned char key[32];
RAND_bytes(key, sizeof(key));

CryptoContext *encryptor = CreateSymmetricEncryptionContext(key);
CryptoContext *decryptor = CreateSymmetricDecryptionContext(key);

const unsigned char message[] = "hello";
int cipherLen = -1;
const unsigned char *cipher = Run(encryptor, message, sizeof(message), cipherLen);

int plainLen = -1;
const unsigned char *plain = Run(decryptor, cipher, cipherLen, plainLen);
// cipher stays valid until the next run of encryptor, plain until the next run of decryptor

FreeContext(encryptor);
FreeContext(decryptor);
```

Both contexts can be run as many times as needed. Each encryption gets its own IV, so encrypting
the same message twice gives different outputs.

## 4.5 Failures

**Table 4.2:** When symmetric encryption and decryption fail.

| Operation | Fails when |
|---|---|
| Creating a context | `key` is `nullptr`; memory runs out |
| Encryption | No random IV can be generated; memory runs out |
| Decryption | The input is shorter than 28 bytes; the tag does not match: wrong key, or any byte of the IV, ciphertext or tag was changed |

A failed run returns `nullptr` and sets `outLen` to `-1`. When decryption fails because of the tag,
OpenSSL has already written unchecked plaintext into the library's buffer. The library wipes that
buffer before it reports the failure, so unauthenticated data never reaches the caller.

## 4.6 Summary

Symmetric encryption uses AES-256-GCM with a 32-byte key and a fresh random 12-byte IV for every
message. The output is `iv ‖ ciphertext ‖ tag`, 28 bytes longer than the plaintext. Decryption
fails on input shorter than 28 bytes and on any change to the data, and never returns unchecked
plaintext.
