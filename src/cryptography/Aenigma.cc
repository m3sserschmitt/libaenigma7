// SPDX-License-Identifier: MIT
// Copyright (c) 2022-2026 Romulus-Emanuel Ruja <romulus.ruja@aenigma.ro>

#include "cryptography/Aenigma.hh"
#include "cryptography/PublicKey.hh"
#include "cryptography/CryptoContextBuilder.hh"
#include "cryptography/SecureMemory.hh"
#include <climits>
#include <memory>
#include <openssl/crypto.h>

static int HexDigitValue(char c)
{
    if (c >= '0' and c <= '9')
    {
        return c - '0';
    }
    if (c >= 'a' and c <= 'f')
    {
        return c - 'a' + 10;
    }
    if (c >= 'A' and c <= 'F')
    {
        return c - 'A' + 10;
    }
    return -1;
}

// Strict parser: exactly 2 * ADDRESS_SIZE hex digits, nothing else (no prefix, sign or whitespace).
static bool Sha256HexToBytes(const char *sha256Hex, unsigned char *out)
{
    const size_t stringSize = 2 * ADDRESS_SIZE;

    // strnlen bounds the scan, so an unterminated string is not read past one extra character
    if (strnlen(sha256Hex, stringSize + 1) != stringSize)
    {
        return false;
    }

    for (size_t i = 0; i < ADDRESS_SIZE; i++)
    {
        int high = HexDigitValue(sha256Hex[2 * i]);
        int low = HexDigitValue(sha256Hex[2 * i + 1]);

        if (high < 0 or low < 0)
        {
            return false;
        }

        out[i] = (unsigned char)((high << 4) | low);
    }

    return true;
}

// big-endian, ONION_HEADER_SIZE bytes; callers keep size within MAX_ONION_ENVELOPE_SIZE
static void EncodeOnionSize(unsigned int size, unsigned char *out)
{
    for (int i = ONION_HEADER_SIZE - 1; i >= 0; i--)
    {
        out[i] = (unsigned char)(size & 0xFF);
        size >>= 8;
    }
}

static int GetOnionSize(unsigned int plaintextLen, const char *key)
{
    // reject before any arithmetic, so huge lengths cannot overflow the size computation
    if (plaintextLen > MAX_ONION_ENVELOPE_SIZE)
    {
        return -1;
    }

    int envelopeSize = GetEnvelopeSize(plaintextLen + ADDRESS_SIZE, key);

    // EncodeOnionSize would silently truncate anything larger
    if (envelopeSize < 0 or envelopeSize > MAX_ONION_ENVELOPE_SIZE)
    {
        return -1;
    }

    return envelopeSize + ONION_HEADER_SIZE;
}

static bool Seal(const unsigned char *in, unsigned int inLen, const char *key, const char *address, unsigned char *out, int &outLen)
{
    CryptoContext *ctx = nullptr;
    outLen = -1;

    if (!key || !address || !(ctx = CreateAsymmetricEncryptionContext(key)))
    {
        return false;
    }

    if (!Sha256HexToBytes(address, out))
    {
        FreeContext(ctx);
        return false;
    }
    // in may be null for an empty payload; memcpy requires a valid pointer even for 0 bytes
    if (inLen > 0)
    {
        memcpy(out + ADDRESS_SIZE, in, inLen);
    }

    const EncrypterResult *result = RunEx(ctx, out, inLen + ADDRESS_SIZE);

    // RunEx returns nullptr when the operation fails
    if (not result or result->isError())
    {
        FreeContext(ctx);
        return false;
    }

    outLen = (int)result->getDataSize() + ONION_HEADER_SIZE;
    memcpy(out + ONION_HEADER_SIZE, result->getData(), result->getDataSize());
    EncodeOnionSize(result->getDataSize(), out);

    FreeContext(ctx);
    return true;
}

#ifndef __ANDROID__
// Lengths are measured one byte past the limit, so an over-long string is rejected by the
// checks below instead of being silently truncated to its first MAX bytes.
extern "C" bool SetMasterPassphraseName(const char *name)
{
    if (not name)
    {
        return false;
    }

    return PrivateKey::setMasterPassphraseName(name, strnlen(name, MASTER_PASSPHRASE_MAX_NAME_SIZE + 1));
}

extern "C" int GetMasterPassphraseName(char *name, unsigned int capacity)
{
    return PrivateKey::getMasterPassphraseName(name, capacity);
}

extern "C" int SearchPersistentMasterPassphrase()
{
    return PrivateKey::searchPersistentMasterPassphrase();
}

extern "C" int SearchMasterPassphrase()
{
    return PrivateKey::searchMasterPassphrase();
}

extern "C" int CreateMasterPassphrase(const char *passphrase)
{
    if (not passphrase)
    {
        return -1;
    }

    return PrivateKey::createMasterPassphrase(passphrase, strnlen(passphrase, MAX_KERNEL_KEY_SIZE + 1));
}

extern "C" int CreatePersistentMasterPassphrase(const char *passphrase)
{
    if (not passphrase)
    {
        return -1;
    }

    return PrivateKey::createPersistentMasterPassphrase(passphrase, strnlen(passphrase, MAX_KERNEL_KEY_SIZE + 1));
}

extern "C" bool RemoveMasterPassphrase()
{
    return PrivateKey::removeMasterPassphrase();
}

extern "C" int SearchNamedMasterPassphrase(const char *name)
{
    if (not name)
    {
        return -1;
    }

    return PrivateKey::searchNamedMasterPassphrase(name, strnlen(name, MASTER_PASSPHRASE_MAX_NAME_SIZE + 1));
}

extern "C" int SearchNamedPersistentMasterPassphrase(const char *name)
{
    if (not name)
    {
        return -1;
    }

    return PrivateKey::searchNamedPersistentMasterPassphrase(name, strnlen(name, MASTER_PASSPHRASE_MAX_NAME_SIZE + 1));
}

extern "C" bool RemoveNamedMasterPassphrase(const char *name)
{
    return name and PrivateKey::removeNamedMasterPassphrase(name, strnlen(name, MASTER_PASSPHRASE_MAX_NAME_SIZE + 1));
}

extern "C" bool RemoveNamedPersistentMasterPassphrase(const char *name)
{
    return name and PrivateKey::removeNamedPersistentMasterPassphrase(name, strnlen(name, MASTER_PASSPHRASE_MAX_NAME_SIZE + 1));
}

extern "C" int CreateNamedMasterPassphrase(const char *name, const char *passphrase)
{
    if (not name or not passphrase)
    {
        return -1;
    }

    return PrivateKey::createNamedMasterPassphrase(name, strnlen(name, MASTER_PASSPHRASE_MAX_NAME_SIZE + 1),
                                                   passphrase, strnlen(passphrase, MAX_KERNEL_KEY_SIZE + 1));
}

extern "C" int CreateNamedPersistentMasterPassphrase(const char *name, const char *passphrase)
{
    if (not name or not passphrase)
    {
        return -1;
    }

    return PrivateKey::createNamedPersistentMasterPassphrase(name, strnlen(name, MASTER_PASSPHRASE_MAX_NAME_SIZE + 1),
                                                             passphrase, strnlen(passphrase, MAX_KERNEL_KEY_SIZE + 1));
}

extern "C" int GetMasterPassphraseMaxNameSize()
{
    return MASTER_PASSPHRASE_MAX_NAME_SIZE;
}

extern "C" const char *GetMasterPassphraseDefaultName()
{
    return MASTER_PASSPHRASE_DEFAULT_NAME;
}
#endif

// No extern "C" function in this file may let an exception escape: unwinding through a C caller
// (C, JNI, P/Invoke) is undefined behaviour. Functions that can allocate catch everything and
// report an allocation failure (std::bad_alloc) with their usual failure value.

// Runs one builder chain; the builder is released even if building throws.
template <typename Build>
static CryptoContext *BuildContext(Build build)
{
    try
    {
        std::unique_ptr<ICryptoContextBuilderType> builder(CryptoContextBuilder::Create());
        return build(builder.get());
    }
    catch (...)
    {
        return nullptr;
    }
}

extern "C" CryptoContext *CreateSymmetricEncryptionContext(const unsigned char *key)
{
    return BuildContext([&](ICryptoContextBuilderType *builder)
                        { return builder->useAes()->useEncryption()->setKey(key)->build(); });
}

extern "C" CryptoContext *CreateSymmetricDecryptionContext(const unsigned char *key)
{
    return BuildContext([&](ICryptoContextBuilderType *builder)
                        { return builder->useAes()->useDecryption()->setKey(key)->build(); });
}

extern "C" CryptoContext *CreateAsymmetricDecryptionContext(const char *key, const char *passphrase)
{
    return BuildContext([&](ICryptoContextBuilderType *builder)
                        { return builder->useRsa()->useUnsealing()->setKey(key, passphrase)->build(); });
}

extern "C" CryptoContext *CreateAsymmetricEncryptionContext(const char *key)
{
    return BuildContext([&](ICryptoContextBuilderType *builder)
                        { return builder->useRsa()->useSealing()->setKey(key)->build(); });
}

extern "C" CryptoContext *CreateAsymmetricEncryptionContextFromFile(const char *path)
{
    return BuildContext([&](ICryptoContextBuilderType *builder)
                        { return builder->useRsa()->useSealing()->readKeyData(path)->build(); });
}

extern "C" CryptoContext *CreateAsymmetricDecryptionContextFromFile(const char *file, const char *passphrase)
{
    return BuildContext([&](ICryptoContextBuilderType *builder)
                        { return builder->useRsa()->useUnsealing()->readKeyData(file, passphrase)->build(); });
}

extern "C" CryptoContext *CreateSignatureContext(const char *key, const char *passphrase)
{
    return BuildContext([&](ICryptoContextBuilderType *builder)
                        { return builder->useRsa()->useSignature()->setKey(key, passphrase)->build(); });
}

extern "C" CryptoContext *CreateVerificationContext(const char *key)
{
    return BuildContext([&](ICryptoContextBuilderType *builder)
                        { return builder->useRsa()->useSignatureVerification()->setKey(key)->build(); });
}

extern "C" CryptoContext *CreateSignatureContextFromFile(const char *path, const char *passphrase)
{
    return BuildContext([&](ICryptoContextBuilderType *builder)
                        { return builder->useRsa()->useSignature()->readKeyData(path, passphrase)->build(); });
}

extern "C" CryptoContext *CreateVerificationContextFromFile(const char *path)
{
    return BuildContext([&](ICryptoContextBuilderType *builder)
                        { return builder->useRsa()->useSignatureVerification()->readKeyData(path)->build(); });
}

extern "C" void FreeContext(CryptoContext *context)
{
    delete context;
}

extern "C" const EncrypterResult *RunEx(CryptoContext *ctx, const unsigned char *in, unsigned int inLen)
{
    try
    {
        if (not ctx or not ctx->setInput(in, inLen) or not ctx->run())
        {
            return nullptr;
        }

        return ctx->getOutput();
    }
    catch (...)
    {
        return nullptr;
    }
}

extern "C" const unsigned char *Run(CryptoContext *ctx, const unsigned char *in, unsigned int inLen, int &outLen)
{
    const EncrypterData *ciphertext = RunEx(ctx, in, inLen);

    // outLen is an int: an output that does not fit is reported as a failure, not truncated
    if (not ciphertext or ciphertext->isError() or ciphertext->getDataSize() > INT_MAX)
    {
        outLen = -1;
        return nullptr;
    }

    outLen = (int)ciphertext->getDataSize();
    return ciphertext->getData();
}

extern "C" bool RunVerification(CryptoContext *ctx, const unsigned char *in, unsigned int inLen)
{
    // any other context also runs on the input and succeeds (an encryption context encrypts it), which
    // would read as a valid signature: refuse it before running, so its last output stays valid
    if (not ctx or ctx->getOperation() != CryptoOperation::Verification)
    {
        return false;
    }

    const EncrypterData *plaintext = RunEx(ctx, in, inLen);

    return plaintext != nullptr and not plaintext->isError();
}

extern "C" unsigned int DecodeOnionSize(const unsigned char *onion)
{
    if (not onion)
    {
        return 0;
    }

    // big-endian, the inverse of EncodeOnionSize; integer shifts, no floating point
    unsigned int size = 0;
    for (int i = 0; i < ONION_HEADER_SIZE; i++)
    {
        size = (size << 8) | onion[i];
    }

    return size;
}

// Only a private-key decryption context can remove a layer. Any other context also runs on the
// envelope and may succeed (an encryption context encrypts it), and its output would be taken for
// the next address and inner layer: refuse it before running, so its last output stays valid.
static bool IsUnsealingContext(const CryptoContext *ctx)
{
    return ctx and ctx->getOperation() == CryptoOperation::Unsealing;
}

extern "C" const unsigned char *UnsealOnion(CryptoContext *ctx, const unsigned char *onion, int &plaintextLen)
{
    plaintextLen = -1;
    if (not onion or not IsUnsealingContext(ctx))
    {
        return nullptr;
    }

    const unsigned char *ciphertext = onion + ONION_HEADER_SIZE;
    unsigned int cipherLen = DecodeOnionSize(onion);

    return Run(ctx, ciphertext, cipherLen, plaintextLen);
}

extern "C" const unsigned char *UnsealOnionEx(CryptoContext *ctx, const unsigned char *onion, unsigned int onionLen, int &plaintextLen)
{
    plaintextLen = -1;
    if (not onion or not IsUnsealingContext(ctx) or onionLen < ONION_HEADER_SIZE)
    {
        return nullptr;
    }

    // the header is untrusted input: the envelope it announces must fill the onion exactly. Shorter
    // (truncated or forged header) would be read past the buffer; longer means a framing error
    // (e.g. onions concatenated) or bytes not covered by authentication.
    unsigned int cipherLen = DecodeOnionSize(onion);
    if (cipherLen != onionLen - ONION_HEADER_SIZE)
    {
        return nullptr;
    }

    return Run(ctx, onion + ONION_HEADER_SIZE, cipherLen, plaintextLen);
}

// Owns a layer buffer while it is being sealed: Seal copies the payload in before encrypting it, so a
// layer released on failure (or by an exception) may still hold plaintext and is wiped first.
struct WipingDelete
{
    size_t size;
    void operator()(unsigned char *buffer) const
    {
        if (buffer)
        {
            SecureWipe(buffer, size);
        }
        delete[] buffer;
    }
};

typedef std::unique_ptr<unsigned char[], WipingDelete> LayerBuffer;

extern "C" const unsigned char *SealOnion(const unsigned char *plaintext, unsigned int plaintextLen, const char **keys, const char **addresses, unsigned int count, int &outLen)
{
    // a null payload is only valid as an empty payload; an onion needs at least one layer
    if (count == 0 or not keys or not addresses or (not plaintext and plaintextLen > 0))
    {
        outLen = -1;
        return nullptr;
    }

    try
    {
        // the latest sealed layer; it is the input of the next one and is wiped and freed on any failure
        LayerBuffer sealed(nullptr, WipingDelete{0});

        for (unsigned int i = 0; i < count; i++)
        {
            int onionSize = GetOnionSize(plaintextLen, keys[i]);

            if (onionSize < 0 or not addresses[i])
            {
                outLen = -1;
                return nullptr;
            }

            LayerBuffer layer(new unsigned char[onionSize], WipingDelete{(size_t)onionSize});

            if (not Seal(plaintext, plaintextLen, keys[i], addresses[i], layer.get(), outLen) or outLen < 0)
            {
                outLen = -1;
                return nullptr;
            }

            sealed = std::move(layer);
            plaintext = sealed.get();
            plaintextLen = outLen;
        }

        // allocated with new[] and handed over without wiping: the caller releases it with FreeOnion
        // (or delete[])
        return sealed.release();
    }
    catch (...)
    {
        outLen = -1;
        return nullptr;
    }
}

extern "C" void FreeOnion(const unsigned char *onion)
{
    // ciphertext only (the sealed payload and addresses are encrypted), so it is not wiped
    delete[] onion;
}

// The size helpers are used to check untrusted lengths, so a result that does not fit is reported as
// a failure instead of wrapping around (which also avoids signed overflow, undefined behaviour). No
// operation accepts more than INT_MAX bytes (see CryptoContext::setInput), so neither do they.

extern "C" int GetAesGcmCiphertextSize(unsigned int plaintext)
{
    if (plaintext > (unsigned int)INT_MAX - IV_SIZE - TAG_SIZE)
    {
        return -1;
    }

    return (int)plaintext + IV_SIZE + TAG_SIZE;
}

extern "C" int GetAesGcmPlaintextSize(unsigned int ciphertext)
{
    if (ciphertext > INT_MAX)
    {
        return -1;
    }

    return (int)ciphertext - TAG_SIZE - IV_SIZE;
}

extern "C" int GetPKeySize(const char *publicKey)
{
    if (!publicKey)
    {
        return -1;
    }

    PublicKey key;
    key.setKeyData((const unsigned char *)publicKey, strlen(publicKey), nullptr);

    return key.getSize();
}

extern "C" int GetEnvelopeSize(unsigned int plaintextLen, const char *publicKey)
{
    int pKeySize = GetPKeySize(publicKey);

    if (pKeySize < 0 or plaintextLen > (unsigned int)(INT_MAX - pKeySize - IV_SIZE - TAG_SIZE))
    {
        return -1;
    }

    return pKeySize + IV_SIZE + TAG_SIZE + (int)plaintextLen;
}

extern "C" int GetOpenEnvelopeSize(unsigned int envelopeSize, const char *publicKey)
{
    int pKeySize = GetPKeySize(publicKey);

    if (pKeySize < 0 or envelopeSize > INT_MAX)
    {
        return -1;
    }

    return (int)envelopeSize - pKeySize - IV_SIZE - TAG_SIZE;
}

extern "C" int GetSignedDataSize(unsigned int dataSize, const char *publicKey)
{
    int pKeySize = GetPKeySize(publicKey);

    if (pKeySize < 0 or dataSize > (unsigned int)(INT_MAX - pKeySize))
    {
        return -1;
    }

    return pKeySize + (int)dataSize;
}

extern "C" int GetAddressSize()
{
    return ADDRESS_SIZE;
}

extern "C" int GetSymmetricKeySize()
{
    return SYMMETRIC_KEY_SIZE;
}

extern "C" int GetAesGcmIvSize()
{
    return IV_SIZE;
}

extern "C" int GetAesGcmTagSize()
{
    return TAG_SIZE;
}

extern "C" int GetOnionHeaderSize()
{
    return ONION_HEADER_SIZE;
}

extern "C" int GetMaxOnionEnvelopeSize()
{
    return MAX_ONION_ENVELOPE_SIZE;
}

extern "C" const char *GetOpenSslVersion()
{
    // the libcrypto loaded at run time, which can differ from the headers the library was built with
    return OpenSSL_version(OPENSSL_VERSION);
}

// set by CMakeLists.txt from project(VERSION); a build without it must not report a made-up version
#ifndef LIBAENIGMA_VERSION
#error "LIBAENIGMA_VERSION is not defined: build the library with its CMakeLists.txt"
#endif

extern "C" const char *GetLibraryVersion()
{
    return LIBAENIGMA_VERSION;
}
