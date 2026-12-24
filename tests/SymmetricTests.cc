// SPDX-License-Identifier: MIT
// Copyright (c) 2022-2026 Romulus-Emanuel Ruja <romulus.ruja@aenigma.ro>

#include "TestFramework.hh"
#include "TestUtils.hh"
#include "TestData.hh"

// Layout of AES-256-GCM output: IV (12) | ciphertext (= plaintext length) | tag (16)

TEST_CASE(SymmetricEncryptionOutputSize)
{
    ContextPtr ctx(CreateSymmetricEncryptionContext(symmetricKey));
    REQUIRE(ctx);

    for (int i = 0; i < 8; i++)
    {
        Bytes out;
        CHECK(RunCopy(ctx.get(), plaintext, plaintextLen, out));
        CHECK((int)out.size() == symmetricCipherLen);
        CHECK((int)out.size() == GetAesGcmCiphertextSize(plaintextLen));
    }
}

TEST_CASE(SymmetricDecryptionKnownVector)
{
    ContextPtr ctx(CreateSymmetricDecryptionContext(symmetricKey));
    REQUIRE(ctx);

    for (int i = 0; i < 8; i++)
    {
        Bytes out;
        CHECK(RunCopy(ctx.get(), symmetricCiphertext, symmetricCipherLen, out));
        CHECK(out == ToBytes(plaintext, plaintextLen));
    }
}

TEST_CASE(SymmetricRoundTrip)
{
    ContextPtr enc(CreateSymmetricEncryptionContext(symmetricKey));
    ContextPtr dec(CreateSymmetricDecryptionContext(symmetricKey));
    REQUIRE(enc);
    REQUIRE(dec);

    for (unsigned int len : {1u, 15u, 16u, 17u, 255u, 4096u, 1u << 20})
    {
        Bytes message = Pattern(len), ciphertext, decrypted;
        CHECK(RunCopy(enc.get(), message, ciphertext));
        CHECK((int)ciphertext.size() == GetAesGcmCiphertextSize(len));
        CHECK(RunCopy(dec.get(), ciphertext, decrypted));
        CHECK(decrypted == message);
    }
}

TEST_CASE(SymmetricRoundTripEmptyPlaintext)
{
    ContextPtr enc(CreateSymmetricEncryptionContext(symmetricKey));
    ContextPtr dec(CreateSymmetricDecryptionContext(symmetricKey));
    REQUIRE(enc);
    REQUIRE(dec);

    unsigned char empty[1] = {0};
    Bytes ciphertext, decrypted;
    CHECK(RunCopy(enc.get(), empty, 0, ciphertext));
    CHECK(ciphertext.size() == IV_SIZE + TAG_SIZE);
    CHECK(RunCopy(dec.get(), ciphertext, decrypted));
    CHECK(decrypted.empty());
}

TEST_CASE(SymmetricEncryptionUsesFreshIV)
{
    ContextPtr ctx(CreateSymmetricEncryptionContext(symmetricKey));
    REQUIRE(ctx);

    Bytes first, second;
    REQUIRE(RunCopy(ctx.get(), plaintext, plaintextLen, first));
    REQUIRE(RunCopy(ctx.get(), plaintext, plaintextLen, second));
    CHECK(!std::equal(first.begin(), first.begin() + IV_SIZE, second.begin()));
    CHECK(first != second);
}

TEST_CASE(SymmetricDecryptionWithWrongKeyFails)
{
    ContextPtr ctx(CreateSymmetricDecryptionContext(otherSymmetricKey));

    int outLen = 0;
    CHECK(!Run(ctx.get(), symmetricCiphertext, symmetricCipherLen, outLen));
    CHECK(outLen == -1);
}

TEST_CASE(SymmetricDecryptionOfInvalidCiphertextFails)
{
    ContextPtr ctx(CreateSymmetricDecryptionContext(symmetricKey));
    REQUIRE(ctx);

    int outLen = 0;
    CHECK(!Run(ctx.get(), invalidSymmetricCiphertext, invalidSymmetricCipherLen, outLen));
    CHECK(outLen == -1);
}

TEST_CASE(SymmetricDecryptionDetectsTampering)
{
    ContextPtr enc(CreateSymmetricEncryptionContext(symmetricKey));
    ContextPtr dec(CreateSymmetricDecryptionContext(symmetricKey));
    REQUIRE(enc);
    REQUIRE(dec);

    Bytes message = Pattern(64), ciphertext;
    REQUIRE(RunCopy(enc.get(), message, ciphertext));

    // first byte of IV, ciphertext body and tag, and last byte of the tag
    for (size_t position : {(size_t)0, (size_t)IV_SIZE, (size_t)IV_SIZE + 64, ciphertext.size() - 1})
    {
        Bytes tampered = ciphertext, out;
        tampered[position] ^= 0x01;
        CHECK(!RunCopy(dec.get(), tampered, out));
    }

    Bytes truncated(ciphertext.begin(), ciphertext.end() - 1), out;
    CHECK(!RunCopy(dec.get(), truncated, out));
}

TEST_CASE(SymmetricContextUsableAfterFailure)
{
    ContextPtr dec(CreateSymmetricDecryptionContext(symmetricKey));
    REQUIRE(dec);

    Bytes out;
    CHECK(!RunCopy(dec.get(), invalidSymmetricCiphertext, invalidSymmetricCipherLen, out));
    CHECK(RunCopy(dec.get(), symmetricCiphertext, symmetricCipherLen, out));
    CHECK(out == ToBytes(plaintext, plaintextLen));
}

TEST_CASE(SymmetricEncryptionAndDecryptionContextsAreNotInterchangeable)
{
    ContextPtr enc(CreateSymmetricEncryptionContext(symmetricKey));
    REQUIRE(enc);

    // feeding ciphertext into an encryption context just encrypts it again
    Bytes out;
    CHECK(RunCopy(enc.get(), symmetricCiphertext, symmetricCipherLen, out));
    CHECK((int)out.size() == GetAesGcmCiphertextSize(symmetricCipherLen));
}

TEST_CASE(SymmetricDecryptionRejectsInputShorterThanIVAndTag)
{
    ContextPtr ctx(CreateSymmetricDecryptionContext(symmetricKey));
    REQUIRE(ctx);

    // every length that cannot hold IV + tag; exact-size heap buffers so ASan sees any over-read
    for (unsigned int len = 0; len < IV_SIZE + TAG_SIZE; len++)
    {
        Bytes input = Pattern(len), out;
        CHECK(!RunCopy(ctx.get(), input.data(), len, out));
    }

    // the context must still work afterwards
    Bytes out;
    CHECK(RunCopy(ctx.get(), symmetricCiphertext, symmetricCipherLen, out));
    CHECK(out == ToBytes(plaintext, plaintextLen));
}

// RAND_set_rand_method is deprecated in OpenSSL 3 but still supported; it is the simplest way
// to make RAND_bytes fail on demand
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
#include <openssl/rand.h>

static int FailingRandBytes(unsigned char *, int) { return 0; }
static int FailingRandStatus() { return 0; }

// installs an RNG that always fails for the lifetime of the object
struct FailingRandomGenerator
{
    RAND_METHOD method{};
    const RAND_METHOD *previous;

    FailingRandomGenerator() : previous(RAND_get_rand_method())
    {
        method.bytes = FailingRandBytes;
        method.status = FailingRandStatus;
        RAND_set_rand_method(&method);
    }

    ~FailingRandomGenerator() { RAND_set_rand_method(previous); }
};

TEST_CASE(SymmetricEncryptionFailsWhenRandomGeneratorFails)
{
    ContextPtr ctx(CreateSymmetricEncryptionContext(symmetricKey));
    REQUIRE(ctx);

    {
        FailingRandomGenerator failingRng;
        unsigned char probe[IV_SIZE];
        REQUIRE(RAND_bytes(probe, IV_SIZE) != 1);

        // without a random IV, encryption must not produce output
        int outLen = 0;
        CHECK(!Run(ctx.get(), plaintext, plaintextLen, outLen));
        CHECK(outLen == -1);
    }

    // with the RNG restored the same context works again
    ContextPtr dec(CreateSymmetricDecryptionContext(symmetricKey));
    REQUIRE(dec);
    Bytes ciphertext, decrypted;
    CHECK(RunCopy(ctx.get(), plaintext, plaintextLen, ciphertext));
    CHECK(RunCopy(dec.get(), ciphertext, decrypted));
    CHECK(decrypted == ToBytes(plaintext, plaintextLen));
}
#pragma GCC diagnostic pop
