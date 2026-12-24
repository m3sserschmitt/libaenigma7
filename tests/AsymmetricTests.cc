// SPDX-License-Identifier: MIT
// Copyright (c) 2022-2026 Romulus-Emanuel Ruja <romulus.ruja@aenigma.ro>

#include "TestFramework.hh"
#include "TestUtils.hh"
#include "TestData.hh"

// Envelope layout: encrypted key (= RSA key size) | IV (12) | ciphertext | tag (16)

static const int EncryptedKeySize = 256; // 2048-bit RSA fixtures

TEST_CASE(AsymmetricEncryptionOutputSize)
{
    ContextPtr ctx(CreateAsymmetricEncryptionContext(publicKey));
    REQUIRE(ctx);

    for (int i = 0; i < 8; i++)
    {
        Bytes out;
        CHECK(RunCopy(ctx.get(), plaintext, plaintextLen, out));
        CHECK((int)out.size() == asymmetricCipherLen);
        CHECK((int)out.size() == GetEnvelopeSize(plaintextLen, publicKey));
    }
}

TEST_CASE(AsymmetricDecryptionKnownVector)
{
    ContextPtr ctx(CreateAsymmetricDecryptionContext(privateKey, privateKeyPassphrase));
    REQUIRE(ctx);

    for (int i = 0; i < 8; i++)
    {
        Bytes out;
        CHECK(RunCopy(ctx.get(), asymmetricCiphertext, asymmetricCipherLen, out));
        CHECK(out == ToBytes(plaintext, plaintextLen));
    }
}

TEST_CASE(AsymmetricDecryptionFromFile)
{
    ContextPtr ctx(CreateAsymmetricDecryptionContextFromFile(privateKeyFile, privateKeyPassphrase));
    REQUIRE(ctx);

    Bytes out;
    CHECK(RunCopy(ctx.get(), asymmetricCiphertext, asymmetricCipherLen, out));
    CHECK(out == ToBytes(plaintext, plaintextLen));
}

TEST_CASE(AsymmetricRoundTrip)
{
    ContextPtr enc(CreateAsymmetricEncryptionContext(publicKey));
    ContextPtr dec(CreateAsymmetricDecryptionContext(privateKey, privateKeyPassphrase));
    REQUIRE(enc);
    REQUIRE(dec);

    for (unsigned int len : {1u, 16u, 255u, 4096u, 1u << 20})
    {
        Bytes message = Pattern(len), envelope, opened;
        CHECK(RunCopy(enc.get(), message, envelope));
        CHECK((int)envelope.size() == GetEnvelopeSize(len, publicKey));
        CHECK(RunCopy(dec.get(), envelope, opened));
        CHECK(opened == message);
        CHECK((int)opened.size() == GetOpenEnvelopeSize((unsigned int)envelope.size(), publicKey));
    }
}

TEST_CASE(AsymmetricRoundTripEmptyPlaintext)
{
    ContextPtr enc(CreateAsymmetricEncryptionContext(publicKey));
    ContextPtr dec(CreateAsymmetricDecryptionContext(privateKey, privateKeyPassphrase));
    REQUIRE(enc);
    REQUIRE(dec);

    unsigned char empty[1] = {0};
    Bytes envelope, opened;
    CHECK(RunCopy(enc.get(), empty, 0, envelope));
    CHECK((int)envelope.size() == EncryptedKeySize + IV_SIZE + TAG_SIZE);
    CHECK(RunCopy(dec.get(), envelope, opened));
    CHECK(opened.empty());
}

TEST_CASE(AsymmetricRoundTripUnencryptedPrivateKey)
{
    ContextPtr enc(CreateAsymmetricEncryptionContext(otherPrivateKeyPublic));
    ContextPtr dec(CreateAsymmetricDecryptionContext(otherPrivateKey));
    REQUIRE(enc);
    REQUIRE(dec);

    Bytes message = Pattern(100), envelope, opened;
    CHECK(RunCopy(enc.get(), message, envelope));
    CHECK(RunCopy(dec.get(), envelope, opened));
    CHECK(opened == message);
}

TEST_CASE(AsymmetricEncryptionIsRandomized)
{
    ContextPtr ctx(CreateAsymmetricEncryptionContext(publicKey));
    REQUIRE(ctx);

    Bytes first, second;
    REQUIRE(RunCopy(ctx.get(), plaintext, plaintextLen, first));
    REQUIRE(RunCopy(ctx.get(), plaintext, plaintextLen, second));
    CHECK(first != second);
}

TEST_CASE(AsymmetricEncryptionWithInvalidKeyFails)
{
    ContextPtr ctx(CreateAsymmetricEncryptionContext(invalidPublicKey));

    int outLen = 0;
    CHECK(!Run(ctx.get(), plaintext, plaintextLen, outLen));
    CHECK(outLen == -1);
}

TEST_CASE(AsymmetricDecryptionWithInvalidKeyFails)
{
    ContextPtr ctx(CreateAsymmetricDecryptionContext(invalidPrivateKey, privateKeyPassphrase));

    int outLen = 0;
    CHECK(!Run(ctx.get(), asymmetricCiphertext, asymmetricCipherLen, outLen));
    CHECK(outLen == -1);
}

TEST_CASE(AsymmetricDecryptionWithWrongPassphraseFails)
{
    ContextPtr ctx(CreateAsymmetricDecryptionContext(privateKey, "wrong passphrase"));

    int outLen = 0;
    CHECK(!Run(ctx.get(), asymmetricCiphertext, asymmetricCipherLen, outLen));
    CHECK(outLen == -1);
}

TEST_CASE(AsymmetricDecryptionWithOtherKeyFails)
{
    ContextPtr ctx(CreateAsymmetricDecryptionContext(otherPrivateKey));
    REQUIRE(ctx);

    int outLen = 0;
    CHECK(!Run(ctx.get(), asymmetricCiphertext, asymmetricCipherLen, outLen));
    CHECK(outLen == -1);
}

TEST_CASE(AsymmetricDecryptionFromMissingFileFails)
{
    ContextPtr ctx(CreateAsymmetricDecryptionContextFromFile(LIBAENIGMA_TEST_DATA_DIR "/does-not-exist.pem", privateKeyPassphrase));

    int outLen = 0;
    CHECK(!Run(ctx.get(), asymmetricCiphertext, asymmetricCipherLen, outLen));
    CHECK(outLen == -1);
}

TEST_CASE(AsymmetricDecryptionOfInvalidCiphertextFails)
{
    ContextPtr ctx(CreateAsymmetricDecryptionContext(privateKey, privateKeyPassphrase));
    REQUIRE(ctx);

    int outLen = 0;
    CHECK(!Run(ctx.get(), invalidAsymmetricCiphertext, invalidAsymmetricCipherLen, outLen));
    CHECK(outLen == -1);
}

TEST_CASE(AsymmetricDecryptionDetectsTampering)
{
    ContextPtr enc(CreateAsymmetricEncryptionContext(publicKey));
    ContextPtr dec(CreateAsymmetricDecryptionContext(privateKey, privateKeyPassphrase));
    REQUIRE(enc);
    REQUIRE(dec);

    Bytes message = Pattern(64), envelope;
    REQUIRE(RunCopy(enc.get(), message, envelope));

    // encrypted key, IV, ciphertext body, tag
    for (size_t position : {(size_t)0, (size_t)EncryptedKeySize, (size_t)EncryptedKeySize + IV_SIZE, envelope.size() - 1})
    {
        Bytes tampered = envelope, out;
        tampered[position] ^= 0x01;
        CHECK(!RunCopy(dec.get(), tampered, out));
    }

    Bytes truncated(envelope.begin(), envelope.end() - 1), out;
    CHECK(!RunCopy(dec.get(), truncated, out));
}

TEST_CASE(AsymmetricContextUsableAfterFailure)
{
    ContextPtr dec(CreateAsymmetricDecryptionContext(privateKey, privateKeyPassphrase));
    REQUIRE(dec);

    Bytes out;
    CHECK(!RunCopy(dec.get(), invalidAsymmetricCiphertext, invalidAsymmetricCipherLen, out));
    CHECK(RunCopy(dec.get(), asymmetricCiphertext, asymmetricCipherLen, out));
    CHECK(out == ToBytes(plaintext, plaintextLen));
}

TEST_CASE(AsymmetricDecryptionRejectsInputShorterThanEnvelopeHeader)
{
    ContextPtr ctx(CreateAsymmetricDecryptionContext(privateKey, privateKeyPassphrase));
    REQUIRE(ctx);

    // every length that cannot hold encrypted key + IV + tag; exact-size heap buffers so ASan sees any over-read
    for (unsigned int len = 0; len < EncryptedKeySize + IV_SIZE + TAG_SIZE; len++)
    {
        Bytes input = Pattern(len), out;
        CHECK(!RunCopy(ctx.get(), input.data(), len, out));
    }

    // the context must still work afterwards
    Bytes out;
    CHECK(RunCopy(ctx.get(), asymmetricCiphertext, asymmetricCipherLen, out));
    CHECK(out == ToBytes(plaintext, plaintextLen));
}

TEST_CASE(AsymmetricDecryptionWithInvalidKeyRejectsAnyInput)
{
    // the key fails to load, so its size is unknown (-1); no length may be trusted
    ContextPtr ctx(CreateAsymmetricDecryptionContext(invalidPrivateKey, privateKeyPassphrase));

    for (unsigned int len : {0u, 1u, 27u, 28u, 29u, 300u})
    {
        Bytes input = Pattern(len), out;
        CHECK(!RunCopy(ctx.get(), input.data(), len, out));
    }
}
