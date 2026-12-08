#include "TestFramework.hh"
#include "TestUtils.hh"
#include "TestData.hh"

#include <cstring>

// Size helpers, version info and generic API behaviour shared by all context types.

TEST_CASE(KeySize)
{
    CHECK(GetPKeySize(publicKey) == 256);
    CHECK(GetPKeySize(publicKey2) == 256);
    CHECK(GetPKeySize(invalidPublicKey) == -1);
    CHECK(GetPKeySize("") == -1);
    CHECK(GetPKeySize(nullptr) == -1);
}

TEST_CASE(EnvelopeSizes)
{
    CHECK(GetEnvelopeSize(plaintextLen, publicKey) == asymmetricCipherLen);
    CHECK(GetEnvelopeSize(0, publicKey) == 256 + IV_SIZE + TAG_SIZE);
    CHECK(GetEnvelopeSize(plaintextLen, invalidPublicKey) == -1);
    CHECK(GetEnvelopeSize(plaintextLen, nullptr) == -1);

    CHECK(GetOpenEnvelopeSize(asymmetricCipherLen, publicKey) == plaintextLen);
    CHECK(GetOpenEnvelopeSize(asymmetricCipherLen, invalidPublicKey) == -1);
}

TEST_CASE(SignedDataSize)
{
    CHECK(GetSignedDataSize(plaintextLen, publicKey) == signedDatalen);
    CHECK(GetSignedDataSize(0, publicKey) == 256);
    CHECK(GetSignedDataSize(plaintextLen, invalidPublicKey) == -1);
}

TEST_CASE(AesGcmSizes)
{
    CHECK(GetAesGcmCiphertextSize(plaintextLen) == (unsigned int)symmetricCipherLen);
    CHECK(GetAesGcmCiphertextSize(0) == IV_SIZE + TAG_SIZE);
    CHECK(GetAesGcmPlaintextSize(symmetricCipherLen) == plaintextLen);
    CHECK(GetAesGcmPlaintextSize(IV_SIZE + TAG_SIZE) == 0);
    CHECK(GetAesGcmPlaintextSize(0) < 0);
}

TEST_CASE(AddressSize)
{
    CHECK(GetAddressSize() == ADDRESS_SIZE);
    CHECK(strlen(address) == 2 * (size_t)GetAddressSize());
}

TEST_CASE(OpenSslVersion)
{
    const char *version = GetOpenSslVersion();
    REQUIRE(version);
    CHECK(strncmp(version, "OpenSSL", 7) == 0);
}

TEST_CASE(NullContextIsRejected)
{
    int outLen = 0;
    CHECK(!Run(nullptr, plaintext, plaintextLen, outLen));
    CHECK(outLen == -1);
    CHECK(!RunEx(nullptr, plaintext, plaintextLen));
    CHECK(!RunVerification(nullptr, signedData, signedDatalen));
    FreeContext(nullptr);
}

TEST_CASE(RunExReportsOutput)
{
    ContextPtr ctx(CreateSymmetricDecryptionContext(symmetricKey));
    REQUIRE(ctx);

    const EncrypterResult *result = RunEx(ctx.get(), symmetricCiphertext, symmetricCipherLen);
    REQUIRE(result);
    CHECK(!result->isError());
    CHECK((int)result->getDataSize() == plaintextLen);
    CHECK(memcmp(result->getData(), plaintext, plaintextLen) == 0);

    CHECK(!RunEx(ctx.get(), invalidSymmetricCiphertext, invalidSymmetricCipherLen));
}

TEST_CASE(ManyContextsCreatedAndFreed)
{
    // run under AENIGMA_ENABLE_SANITIZERS to catch leaks in context setup/teardown
    for (int i = 0; i < 50; i++)
    {
        FreeContext(CreateSymmetricEncryptionContext(symmetricKey));
        FreeContext(CreateSymmetricDecryptionContext(symmetricKey));
        FreeContext(CreateAsymmetricEncryptionContext(publicKey));
        FreeContext(CreateVerificationContext(publicKey));
        FreeContext(CreateAsymmetricEncryptionContext(invalidPublicKey));
        FreeContext(CreateVerificationContext(invalidPublicKey));
    }
}
