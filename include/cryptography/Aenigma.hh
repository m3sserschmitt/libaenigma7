// SPDX-License-Identifier: MIT
// Copyright (c) 2022-2026 Romulus-Emanuel Ruja <romulus.ruja@aenigma.ro>

#ifndef AENIGMA_HH
#define AENIGMA_HH

#include "cryptography/CryptoContext.hh"
#include "cryptography/KernelKeys.hh"

// Conventions for the whole API:
//   - Failure is reported with nullptr, -1 (outLen / plaintextLen / sizes) or false; no function
//     throws or lets an exception escape.
//   - Buffers returned by Run, RunEx, UnsealOnionEx and UnsealOnion belong to the context: do not
//     free them. They stay valid until the next call that runs the same context (Run, RunEx,
//     RunVerification, UnsealOnionEx, UnsealOnion, whether it succeeds or fails) or until
//     FreeContext; then they are wiped and freed. Copy what must outlive that.
//   - The buffer returned by SealOnion belongs to the caller, who releases it with FreeOnion (or,
//     as before 7.2, with delete[]).
//   - A context may be used by one thread at a time; different threads may use different contexts.
extern "C"
{
#ifndef __ANDROID__
    // Master passphrase, used to decrypt private keys when no explicit passphrase is given.
    // Threads: the name is shared by the whole process. The passphrase itself is per thread: it
    // lives in the calling thread's kernel keyring, so each thread that decrypts with it must
    // first create it or find it (Search...). A failed search or create keeps the thread's
    // current master passphrase.
    bool SetMasterPassphraseName(const char *name);

    // Copies the name set by SetMasterPassphraseName (or the default name, if none was set), followed
    // by a terminating 0, into name, and returns its length; -1 if name is nullptr or the name and its
    // terminator do not fit in capacity bytes, in which case name is left untouched. A capacity of
    // GetMasterPassphraseMaxNameSize() + 1 always suffices. The name is copied rather than returned
    // as a pointer because another thread may change it at any time.
    int GetMasterPassphraseName(char *name, unsigned int capacity);

    int SearchPersistentMasterPassphrase();

    int SearchMasterPassphrase();

    int CreateMasterPassphrase(const char *passphrase);

    int CreatePersistentMasterPassphrase(const char *passphrase);

    bool RemoveMasterPassphrase();

    // As the functions above, but with the name given in each call instead of the shared one set by
    // SetMasterPassphraseName, which they neither read nor change. They set the calling thread's
    // master passphrase in the same way, and RemoveMasterPassphrase removes it. Useful when threads
    // keep different persistent passphrases: the persistent keyring is shared by all the user's
    // threads and processes, so each needs its own name, and with a per-call name threads cannot
    // race on the shared one. Names follow the same rules (1 to 1024 bytes); -1 (or false) on failure.
    // RemoveNamed... removes the key the matching SearchNamed... would find, without making it the
    // thread's master passphrase first; if it was the thread's master passphrase, the thread no
    // longer has one. false if no such key exists.
    int CreateNamedMasterPassphrase(const char *name, const char *passphrase);

    int CreateNamedPersistentMasterPassphrase(const char *name, const char *passphrase);

    int SearchNamedMasterPassphrase(const char *name);

    int SearchNamedPersistentMasterPassphrase(const char *name);

    bool RemoveNamedMasterPassphrase(const char *name);

    bool RemoveNamedPersistentMasterPassphrase(const char *name);

    // MASTER_PASSPHRASE_MAX_NAME_SIZE: the longest master passphrase name in bytes, 1024. The longest
    // passphrase is GetKernelKeyMaxSize() bytes.
    int GetMasterPassphraseMaxNameSize();

    // MASTER_PASSPHRASE_DEFAULT_NAME: the name used until SetMasterPassphraseName changes it. A
    // static string: do not free it.
    const char *GetMasterPassphraseDefaultName();
#endif
    // Context creation: nullptr on failure (invalid key, wrong passphrase, unreadable file, out of
    // memory). Release every context with FreeContext.
    //   - symmetric (AES-256-GCM): key is 32 raw bytes;
    //   - asymmetric (RSA): key is a PEM string, path a PEM file; a private key without an explicit
    //     passphrase is decrypted with the master passphrase (fails on Android, which has none).
    CryptoContext *CreateSymmetricEncryptionContext(const unsigned char *key);

    CryptoContext *CreateSymmetricDecryptionContext(const unsigned char *key);

    CryptoContext *CreateAsymmetricEncryptionContext(const char *key);

    CryptoContext *CreateAsymmetricDecryptionContext(const char *key, const char *passphrase = nullptr);

    CryptoContext *CreateAsymmetricEncryptionContextFromFile(const char *path);

    CryptoContext *CreateAsymmetricDecryptionContextFromFile(const char *path, const char *passphrase = nullptr);

    CryptoContext *CreateSignatureContext(const char *key, const char *passphrase = nullptr);

    CryptoContext *CreateVerificationContext(const char *key);

    CryptoContext *CreateSignatureContextFromFile(const char *path, const char *passphrase = nullptr);

    CryptoContext *CreateVerificationContextFromFile(const char *path);

    // Frees the context and every buffer it returned; nullptr is ignored.
    void FreeContext(CryptoContext *context);

    // Runs the context on inLen bytes of in (null only with inLen 0) and returns its output, owned
    // by the context (see above); outLen receives its length. On failure returns nullptr and sets
    // outLen to -1. Output layouts:
    //   - symmetric encryption: IV (12) | ciphertext | tag (16);
    //   - asymmetric encryption: encrypted key (key size) | IV (12) | ciphertext | tag (16);
    //   - signature: data | signature (key size);
    //   - decryption: the plaintext.
    const unsigned char *Run(CryptoContext *ctx, const unsigned char *in, unsigned int inLen, int &outLen);

    // As Run, returning the result object; nullptr on failure. Owned by the context (see above).
    const EncrypterResult *RunEx(CryptoContext *ctx, const unsigned char *in, unsigned int inLen);

    // Wraps plaintext in count layers: layer i is sealed with keys[i] (PEM public key) and carries
    // addresses[i] (64 hex characters, stored as 32 bytes), so keys[count - 1] is the outermost layer.
    // Each layer is a 2-byte big-endian size followed by an envelope of at most 65535 bytes.
    // Returns a buffer the caller releases with FreeOnion, and its length in outLen; on failure
    // returns nullptr and sets outLen to -1.
    const unsigned char *SealOnion(const unsigned char *plaintext, unsigned int plaintextLen, const char **keys, const char **addresses, unsigned int count, int &outLen);

    // Releases an onion returned by SealOnion; nullptr is ignored. The library frees it with the
    // allocator that created it, so callers need not (and from C, JNI or other languages cannot)
    // use delete[]; delete[] keeps working for C++ clients that already use it.
    void FreeOnion(const unsigned char *onion);

    // The envelope size stored in an onion's 2-byte header (the whole onion is 2 bytes longer);
    // 0 for nullptr.
    unsigned int DecodeOnionSize(const unsigned char *onion);

    // Removes one layer with a private-key decryption context: returns the opened layer, owned by the
    // context (see above); plaintextLen receives its length. The layer is returned as it is: layers
    // built by SealOnion hold a 32-byte address followed by the next inner layer (or, for the
    // innermost layer, the plaintext), but the sender controls the contents and an innermost layer
    // may hold no address at all. A caller that splits off the address must first check that
    // plaintextLen >= 32 (ADDRESS_SIZE). On failure returns nullptr and sets
    // plaintextLen to -1. Any other kind of context is refused without running it, so its last output
    // stays valid (since 7.2; before, an encryption context returned its ciphertext as the layer).
    // onionLen is the length of the onion: it must be exactly DecodeOnionSize(onion) + 2, as returned
    // by SealOnion (outLen) or, for an inner layer, plaintextLen - 32. Any other length is rejected
    // without reading past the buffer: shorter means truncated or a forged header, longer means
    // extra bytes after the onion (pass the onion's own length, not the size of a larger buffer).
    const unsigned char *UnsealOnionEx(CryptoContext *ctx, const unsigned char *onion, unsigned int onionLen, int &plaintextLen);

    // As UnsealOnionEx, but without the buffer size: it trusts the onion's 2-byte header, so a
    // truncated or forged onion is read past the end of its buffer. The caller must ensure the
    // buffer holds DecodeOnionSize(onion) + 2 bytes; for onions received from others, prefer
    // UnsealOnionEx. Like UnsealOnionEx, it refuses any context but a private-key decryption context.
    const unsigned char *UnsealOnion(CryptoContext *ctx, const unsigned char *onion, int &plaintextLen);

    // Verifies in = data | signature (as produced by a signature context) with a verification
    // context; false if the signature does not match or on any failure. Any other kind of context is
    // refused with false (since 7.2; before, it ran on the input and returned true), without running
    // it, so its last output stays valid.
    bool RunVerification(CryptoContext *ctx, const unsigned char *in, unsigned int inLen);

    // Size helpers. Results that depend on a key are -1 for an invalid key; a plaintext or open
    // envelope size is negative (any negative value, not only -1) when the ciphertext is too short to
    // be valid: test for < 0. A result that would not fit is -1 instead of wrapping around; before 7.2
    // it wrapped. Lengths over INT_MAX are -1 as well, since no operation accepts them.

    // Returns an int since 7.2 (unsigned int before, with no failure value).
    int GetAesGcmCiphertextSize(unsigned int plaintext);

    int GetAesGcmPlaintextSize(unsigned int ciphertext);

    int GetEnvelopeSize(unsigned int plaintextLen, const char *publicKey);

    int GetOpenEnvelopeSize(unsigned int envelopeSize, const char *publicKey);

    int GetSignedDataSize(unsigned int dataSize, const char *publicKey);

    int GetPKeySize(const char *publicKey);

    int GetAddressSize();

    // Sizes and limits of the formats, for callers that cannot include Constants.hh (C, JNI, C#...).
    // Each returns the value of the matching constant, the same on every platform.

    // SYMMETRIC_KEY_SIZE: bytes of a symmetric (AES-256) key, 32.
    int GetSymmetricKeySize();

    // IV_SIZE: bytes of the AES-GCM nonce that starts every ciphertext and envelope body, 12.
    int GetAesGcmIvSize();

    // TAG_SIZE: bytes of the AES-GCM tag that ends every ciphertext and envelope, 16.
    int GetAesGcmTagSize();

    // ONION_HEADER_SIZE: bytes of the big-endian size header in front of each onion layer, 2.
    int GetOnionHeaderSize();

    // MAX_ONION_ENVELOPE_SIZE: the largest envelope an onion layer's header can describe, 65535.
    int GetMaxOnionEnvelopeSize();

    // The version of the OpenSSL library (libcrypto) loaded at run time, e.g. "OpenSSL 3.0.2 15 Mar 2022".
    const char *GetOpenSslVersion();

    // The version of this library, e.g. "7.2.0": the version it was built as, which is also part of
    // the shared library's file name. A static string: do not free it.
    const char *GetLibraryVersion();
}
#endif
