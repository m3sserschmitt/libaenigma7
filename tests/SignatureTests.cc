// SPDX-License-Identifier: MIT
// Copyright (c) 2022-2026 Romulus-Emanuel Ruja <romulus.ruja@aenigma.ro>

#include "TestFramework.hh"
#include "TestUtils.hh"
#include "TestData.hh"

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <unistd.h>

// Signed data layout: data | RSA-SHA256 signature (= RSA key size)

TEST_CASE(SignatureOutputSize)
{
    ContextPtr ctx(CreateSignatureContext(privateKey, privateKeyPassphrase));
    REQUIRE(ctx);

    for (int i = 0; i < 8; i++)
    {
        Bytes out;
        CHECK(RunCopy(ctx.get(), plaintext, plaintextLen, out));
        CHECK((int)out.size() == signedDatalen);
        CHECK((int)out.size() == GetSignedDataSize(plaintextLen, publicKey));
    }
}

TEST_CASE(SignatureMatchesKnownVector)
{
    // RSA PKCS#1 v1.5 signatures are deterministic
    ContextPtr ctx(CreateSignatureContext(privateKey, privateKeyPassphrase));
    REQUIRE(ctx);

    Bytes out;
    CHECK(RunCopy(ctx.get(), plaintext, plaintextLen, out));
    CHECK(out == ToBytes(signedData, signedDatalen));
}

TEST_CASE(SignatureFromFile)
{
    ContextPtr ctx(CreateSignatureContextFromFile(privateKeyFile, privateKeyPassphrase));
    REQUIRE(ctx);

    Bytes out;
    CHECK(RunCopy(ctx.get(), plaintext, plaintextLen, out));
    CHECK(out == ToBytes(signedData, signedDatalen));
}

TEST_CASE(SignatureVerificationKnownVector)
{
    ContextPtr ctx(CreateVerificationContext(publicKey));
    REQUIRE(ctx);

    for (int i = 0; i < 8; i++)
    {
        CHECK(RunVerification(ctx.get(), signedData, signedDatalen));
    }
}

TEST_CASE(SignatureVerificationFromFile)
{
    char path[] = "/tmp/aenigma_test_public_XXXXXX";
    int fd = mkstemp(path);
    REQUIRE(fd >= 0);
    bool written = write(fd, publicKey, strlen(publicKey)) == (ssize_t)strlen(publicKey);
    close(fd);

    ContextPtr ctx(CreateVerificationContextFromFile(path));
    unlink(path);
    REQUIRE(written);
    REQUIRE(ctx);

    CHECK(RunVerification(ctx.get(), signedData, signedDatalen));
}

TEST_CASE(SignatureRoundTrip)
{
    ContextPtr sign(CreateSignatureContext(privateKey, privateKeyPassphrase));
    ContextPtr verify(CreateVerificationContext(publicKey));
    REQUIRE(sign);
    REQUIRE(verify);

    for (unsigned int len : {1u, 16u, 255u, 4096u, 1u << 20})
    {
        Bytes message = Pattern(len), signedMessage;
        CHECK(RunCopy(sign.get(), message, signedMessage));
        CHECK((int)signedMessage.size() == GetSignedDataSize(len, publicKey));
        CHECK(std::equal(message.begin(), message.end(), signedMessage.begin()));
        CHECK(RunVerification(verify.get(), signedMessage.data(), (unsigned int)signedMessage.size()));
    }
}

TEST_CASE(SignatureRoundTripEmptyData)
{
    ContextPtr sign(CreateSignatureContext(privateKey, privateKeyPassphrase));
    ContextPtr verify(CreateVerificationContext(publicKey));
    REQUIRE(sign);
    REQUIRE(verify);

    unsigned char empty[1] = {0};
    Bytes signedMessage;
    CHECK(RunCopy(sign.get(), empty, 0, signedMessage));
    CHECK((int)signedMessage.size() == GetPKeySize(publicKey));
    CHECK(RunVerification(verify.get(), signedMessage.data(), (unsigned int)signedMessage.size()));
}

TEST_CASE(SignatureWithInvalidKeyFails)
{
    ContextPtr ctx(CreateSignatureContext(invalidPrivateKey, privateKeyPassphrase));

    int outLen = 0;
    CHECK(!Run(ctx.get(), plaintext, plaintextLen, outLen));
    CHECK(outLen == -1);
}

TEST_CASE(SignatureWithWrongPassphraseFails)
{
    ContextPtr ctx(CreateSignatureContext(privateKey, "wrong passphrase"));

    int outLen = 0;
    CHECK(!Run(ctx.get(), plaintext, plaintextLen, outLen));
    CHECK(outLen == -1);
}

TEST_CASE(SignatureVerificationWithInvalidKeyFails)
{
    ContextPtr ctx(CreateVerificationContext(invalidPublicKey));
    CHECK(!RunVerification(ctx.get(), signedData, signedDatalen));
}

TEST_CASE(SignatureVerificationWithOtherKeyFails)
{
    ContextPtr ctx(CreateVerificationContext(otherPublicKey));
    REQUIRE(ctx);
    CHECK(!RunVerification(ctx.get(), signedData, signedDatalen));
}

TEST_CASE(SignatureVerificationDetectsTampering)
{
    ContextPtr ctx(CreateVerificationContext(publicKey));
    REQUIRE(ctx);

    // first and last byte of the data, first and last byte of the signature
    for (int position : {0, plaintextLen - 1, plaintextLen, signedDatalen - 1})
    {
        Bytes tampered = ToBytes(signedData, signedDatalen);
        tampered[position] ^= 0x01;
        CHECK(!RunVerification(ctx.get(), tampered.data(), (unsigned int)tampered.size()));
    }
}

TEST_CASE(SignatureVerificationContextUsableAfterFailure)
{
    ContextPtr ctx(CreateVerificationContext(publicKey));
    REQUIRE(ctx);

    Bytes tampered = ToBytes(signedData, signedDatalen);
    tampered[0] ^= 0x01;
    CHECK(!RunVerification(ctx.get(), tampered.data(), (unsigned int)tampered.size()));
    CHECK(RunVerification(ctx.get(), signedData, signedDatalen));
}

TEST_CASE(SignatureVerificationOfInvalidSignedDataFails)
{
    // invalidSignedData is a corrupted, truncated (249 bytes < 256-byte signature) vector
    ContextPtr ctx(CreateVerificationContext(publicKey));
    REQUIRE(ctx);
    CHECK(!RunVerification(ctx.get(), invalidSignedData, invalidSignedDatalen));
}

TEST_CASE(SignatureVerificationRejectsInputShorterThanSignature)
{
    ContextPtr ctx(CreateVerificationContext(publicKey));
    REQUIRE(ctx);

    // every length that cannot hold a signature; exact-size heap buffers so ASan sees any over-read
    for (int len = 0; len < GetPKeySize(publicKey); len++)
    {
        Bytes input = Pattern(len);
        CHECK(!RunVerification(ctx.get(), input.data(), len));
    }

    // the context must still work afterwards
    CHECK(RunVerification(ctx.get(), signedData, signedDatalen));
}

TEST_CASE(SignatureVerificationWithInvalidKeyRejectsAnyInput)
{
    // the key fails to load, so its size is unknown (-1); no length may be trusted
    ContextPtr ctx(CreateVerificationContext(invalidPublicKey));

    for (unsigned int len : {0u, 1u, 16u, 255u, 256u, 272u})
    {
        Bytes input = Pattern(len);
        CHECK(!RunVerification(ctx.get(), input.data(), len));
    }
}

TEST_CASE(VerificationRefusesOtherContexts)
{
    // every other kind of context would run on the input and succeed; RunVerification must not read
    // that as a valid signature, neither for valid signed data nor for junk
    ContextPtr others[] = {
        ContextPtr(CreateSymmetricEncryptionContext(symmetricKey)),
        ContextPtr(CreateSymmetricDecryptionContext(symmetricKey)),
        ContextPtr(CreateAsymmetricEncryptionContext(publicKey)),
        ContextPtr(CreateAsymmetricDecryptionContext(privateKey, privateKeyPassphrase)),
        ContextPtr(CreateSignatureContext(privateKey, privateKeyPassphrase)),
    };
    Bytes junk = Pattern(512);

    for (ContextPtr &ctx : others)
    {
        REQUIRE(ctx);
        CHECK(!RunVerification(ctx.get(), signedData, signedDatalen));
        CHECK(!RunVerification(ctx.get(), junk.data(), (unsigned int)junk.size()));
    }

    // a refused call does not run the context: its last output stays valid
    CryptoContext *encryptor = others[0].get();
    int outLen = -1;
    const unsigned char *out = Run(encryptor, plaintext, plaintextLen, outLen);
    REQUIRE(out);
    Bytes before = ToBytes(out, outLen);
    CHECK(!RunVerification(encryptor, signedData, signedDatalen));
    CHECK(ToBytes(out, outLen) == before);

    // a verification context still verifies
    ContextPtr verify(CreateVerificationContext(publicKey));
    REQUIRE(verify);
    CHECK(RunVerification(verify.get(), signedData, signedDatalen));
}
