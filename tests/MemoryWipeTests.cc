// SPDX-License-Identifier: MIT
// Copyright (c) 2022-2026 Romulus-Emanuel Ruja <romulus.ruja@aenigma.ro>

#include "TestFramework.hh"
#include "TestUtils.hh"
#include "TestData.hh"
#include "InstrumentedAllocator.hh"

#include <cstring>

// Checks that the library wipes secrets (plaintext, keys, passphrases) before freeing memory that
// held them: every block released with delete while an operation runs is scanned for the secret
// (see InstrumentedAllocator.hh). Inside a scan the tests keep their own copies of the secret in
// static or stack buffers only, so any match is a copy made and freed by the library.
//
// Run this against the Release build too: a plain memset before delete may be optimised away there.

using namespace instrumented_allocator;

static const unsigned int SecretLen = 64;

// distinctive bytes that do not occur by chance in other buffers
static const unsigned char *Secret()
{
    static unsigned char secret[SecretLen];
    for (unsigned int i = 0; i < SecretLen; i++)
    {
        secret[i] = (unsigned char)(0xA5 ^ (i * 29 + 11));
    }
    return secret;
}

// the tail is scanned, so a wipe that clears only a prefix of a buffer is still detected
static const unsigned char *SecretTail() { return Secret() + SecretLen - 16; }
static const size_t SecretTailLen = 16;

template <typename Operation>
static size_t UnwipedCopies(const unsigned char *secret, size_t secretLen, Operation operation)
{
    StartScanningFreedMemory(secret, secretLen);
    operation();
    return StopScanningFreedMemory();
}

TEST_CASE(SymmetricRoundTripWipesPlaintext)
{
    bool roundTrip = false;
    size_t unwiped = UnwipedCopies(SecretTail(), SecretTailLen, [&] {
        CryptoContext *enc = CreateSymmetricEncryptionContext(symmetricKey);
        CryptoContext *dec = CreateSymmetricDecryptionContext(symmetricKey);

        int len = 0;
        const unsigned char *ciphertext = Run(enc, Secret(), SecretLen, len);
        unsigned char copy[SecretLen + IV_SIZE + TAG_SIZE];
        if (ciphertext and len == (int)sizeof(copy))
        {
            memcpy(copy, ciphertext, len);
            const unsigned char *decrypted = Run(dec, copy, len, len);
            roundTrip = decrypted and len == (int)SecretLen and memcmp(decrypted, Secret(), SecretLen) == 0;
        }

        FreeContext(enc);
        FreeContext(dec);
    });

    CHECK(roundTrip);
    CHECK(unwiped == 0);
}

TEST_CASE(SymmetricFailedDecryptionWipesPlaintext)
{
    // GCM decrypts before it checks the tag: the unauthenticated plaintext must not be left behind
    unsigned char ciphertext[SecretLen + IV_SIZE + TAG_SIZE];
    {
        ContextPtr enc(CreateSymmetricEncryptionContext(symmetricKey));
        REQUIRE(enc);
        int len = 0;
        const unsigned char *out = Run(enc.get(), Secret(), SecretLen, len);
        REQUIRE(out and len == (int)sizeof(ciphertext));
        memcpy(ciphertext, out, len);
    }
    ciphertext[sizeof(ciphertext) - 1] ^= 0x01; // tag

    bool failed = false;
    size_t unwiped = UnwipedCopies(SecretTail(), SecretTailLen, [&] {
        CryptoContext *dec = CreateSymmetricDecryptionContext(symmetricKey);
        int len = 0;
        failed = !Run(dec, ciphertext, sizeof(ciphertext), len) and len == -1;
        FreeContext(dec);
    });

    CHECK(failed);
    CHECK(unwiped == 0);
}

TEST_CASE(SymmetricKeyIsWiped)
{
    size_t unwiped = UnwipedCopies(symmetricKey, symmetricKeySize, [] {
        FreeContext(CreateSymmetricEncryptionContext(symmetricKey));
        FreeContext(CreateSymmetricDecryptionContext(symmetricKey));
    });

    CHECK(unwiped == 0);
}

TEST_CASE(AsymmetricRoundTripWipesPlaintext)
{
    bool roundTrip = false;
    size_t unwiped = UnwipedCopies(SecretTail(), SecretTailLen, [&] {
        CryptoContext *enc = CreateAsymmetricEncryptionContext(publicKey);
        CryptoContext *dec = CreateAsymmetricDecryptionContext(privateKey, privateKeyPassphrase);

        int len = 0;
        const unsigned char *envelope = Run(enc, Secret(), SecretLen, len);
        unsigned char copy[256 + IV_SIZE + SecretLen + TAG_SIZE];
        if (envelope and len == (int)sizeof(copy))
        {
            memcpy(copy, envelope, len);
            const unsigned char *opened = Run(dec, copy, len, len);
            roundTrip = opened and len == (int)SecretLen and memcmp(opened, Secret(), SecretLen) == 0;
        }

        FreeContext(enc);
        FreeContext(dec);
    });

    CHECK(roundTrip);
    CHECK(unwiped == 0);
}

TEST_CASE(AsymmetricFailedDecryptionWipesPlaintext)
{
    unsigned char envelope[256 + IV_SIZE + SecretLen + TAG_SIZE];
    {
        ContextPtr enc(CreateAsymmetricEncryptionContext(publicKey));
        REQUIRE(enc);
        int len = 0;
        const unsigned char *out = Run(enc.get(), Secret(), SecretLen, len);
        REQUIRE(out and len == (int)sizeof(envelope));
        memcpy(envelope, out, len);
    }
    envelope[sizeof(envelope) - 1] ^= 0x01; // tag

    bool failed = false;
    size_t unwiped = UnwipedCopies(SecretTail(), SecretTailLen, [&] {
        CryptoContext *dec = CreateAsymmetricDecryptionContext(privateKey, privateKeyPassphrase);
        int len = 0;
        failed = !Run(dec, envelope, sizeof(envelope), len) and len == -1;
        FreeContext(dec);
    });

    CHECK(failed);
    CHECK(unwiped == 0);
}

TEST_CASE(SignatureWipesSignedData)
{
    bool verified = false;
    size_t unwiped = UnwipedCopies(SecretTail(), SecretTailLen, [&] {
        CryptoContext *sign = CreateSignatureContext(privateKey, privateKeyPassphrase);
        CryptoContext *verify = CreateVerificationContext(publicKey);

        int len = 0;
        const unsigned char *signedMessage = Run(sign, Secret(), SecretLen, len);
        unsigned char copy[SecretLen + 256];
        if (signedMessage and len == (int)sizeof(copy))
        {
            memcpy(copy, signedMessage, len);
            verified = RunVerification(verify, copy, len);
        }

        FreeContext(sign);
        FreeContext(verify);
    });

    CHECK(verified);
    CHECK(unwiped == 0);
}

TEST_CASE(OnionRoundTripWipesPayload)
{
    bool roundTrip = false;
    size_t unwiped = UnwipedCopies(SecretTail(), SecretTailLen, [&] {
        const char *keys[] = {publicKey, publicKey2};
        const char *addresses[] = {address, address};
        int onionLength = 0;
        const unsigned char *sealed = SealOnion(Secret(), SecretLen, keys, addresses, 2, onionLength);

        CryptoContext *outer = CreateAsymmetricDecryptionContext(privateKey2, privateKeyPassphrase);
        CryptoContext *inner = CreateAsymmetricDecryptionContext(privateKey, privateKeyPassphrase);
        int len = 0;
        const unsigned char *layer = sealed ? UnsealOnionEx(outer, sealed, onionLength, len) : nullptr;
        int innerLength = len - ADDRESS_SIZE;
        const unsigned char *core = layer ? UnsealOnionEx(inner, layer + ADDRESS_SIZE, innerLength, len) : nullptr;
        roundTrip = core and len == (int)(ADDRESS_SIZE + SecretLen) and
                    memcmp(core + ADDRESS_SIZE, Secret(), SecretLen) == 0;

        FreeContext(outer);
        FreeContext(inner);
        FreeOnion(sealed); // ciphertext only
    });

    CHECK(roundTrip);
    CHECK(unwiped == 0);
}

TEST_CASE(PassphraseCopyIsWiped)
{
    size_t unwiped = UnwipedCopies((const unsigned char *)privateKeyPassphrase, strlen(privateKeyPassphrase), [] {
        FreeContext(CreateAsymmetricDecryptionContext(privateKey, privateKeyPassphrase));
        FreeContext(CreateSignatureContextFromFile(privateKeyFile, privateKeyPassphrase));
    });

    CHECK(unwiped == 0);
}

TEST_CASE(FailedOnionSealWipesPayload)
{
    // an EC key passes SealOnion's size check, so the payload is copied into the layer buffer, but
    // sealing then fails: the buffer is released holding the plaintext unless it is wiped
    bool failed = false;
    size_t unwiped = UnwipedCopies(SecretTail(), SecretTailLen, [&] {
        const char *keys[] = {ecPublicKey};
        const char *addresses[] = {address};
        int onionLength = 0;
        const unsigned char *sealed = SealOnion(Secret(), SecretLen, keys, addresses, 1, onionLength);
        failed = sealed == nullptr and onionLength == -1;
        FreeOnion(sealed);
    });

    CHECK(failed);
    CHECK(unwiped == 0);
}
