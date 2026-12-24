// SPDX-License-Identifier: MIT
// Copyright (c) 2022-2026 Romulus-Emanuel Ruja <romulus.ruja@aenigma.ro>

#include "TestFramework.hh"
#include "TestUtils.hh"
#include "TestData.hh"

#include <climits>
#include <cstring>
#include <openssl/crypto.h>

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
    CHECK(GetAesGcmCiphertextSize(plaintextLen) == (int)symmetricCipherLen);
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

// The size helpers check untrusted lengths: a result that does not fit an int is a failure, never a
// wrapped-around small or negative size
TEST_CASE(SizeHelpersRejectOverflow)
{
    const unsigned int overhead = IV_SIZE + TAG_SIZE;
    const unsigned int keySize = (unsigned int)GetPKeySize(publicKey);

    CHECK(GetAesGcmCiphertextSize(INT_MAX - overhead) == INT_MAX);
    CHECK(GetAesGcmCiphertextSize(INT_MAX - overhead + 1) == -1);
    CHECK(GetAesGcmCiphertextSize(UINT_MAX - 10) == -1);
    CHECK(GetAesGcmCiphertextSize(UINT_MAX) == -1);

    CHECK(GetAesGcmPlaintextSize(INT_MAX) == INT_MAX - (int)overhead);
    CHECK(GetAesGcmPlaintextSize((unsigned int)INT_MAX + 1) == -1);
    CHECK(GetAesGcmPlaintextSize(UINT_MAX) == -1);

    CHECK(GetEnvelopeSize(INT_MAX - keySize - overhead, publicKey) == INT_MAX);
    CHECK(GetEnvelopeSize(INT_MAX - keySize - overhead + 1, publicKey) == -1);
    CHECK(GetEnvelopeSize(INT_MAX, publicKey) == -1);
    CHECK(GetEnvelopeSize(UINT_MAX, publicKey) == -1);

    CHECK(GetOpenEnvelopeSize(INT_MAX, publicKey) == INT_MAX - (int)(keySize + overhead));
    CHECK(GetOpenEnvelopeSize((unsigned int)INT_MAX + 1, publicKey) == -1);
    CHECK(GetOpenEnvelopeSize(UINT_MAX, publicKey) == -1);

    CHECK(GetSignedDataSize(INT_MAX - keySize, publicKey) == INT_MAX);
    CHECK(GetSignedDataSize(INT_MAX - keySize + 1, publicKey) == -1);
    CHECK(GetSignedDataSize(UINT_MAX, publicKey) == -1);

    // too short is still any negative value: callers test < 0
    CHECK(GetAesGcmPlaintextSize(5) == 5 - (int)overhead);
    CHECK(GetOpenEnvelopeSize(10, publicKey) < -1);
}

TEST_CASE(ConstantGetters)
{
    CHECK(GetSymmetricKeySize() == SYMMETRIC_KEY_SIZE);
    CHECK(GetAesGcmIvSize() == IV_SIZE);
    CHECK(GetAesGcmTagSize() == TAG_SIZE);
    CHECK(GetOnionHeaderSize() == ONION_HEADER_SIZE);
    // the name used before 7.2 still compiles, with the same value
    CHECK(ONION_LENGTH_BYTES == ONION_HEADER_SIZE);
    CHECK(GetMaxOnionEnvelopeSize() == MAX_ONION_ENVELOPE_SIZE);
    CHECK(GetMasterPassphraseMaxNameSize() == MASTER_PASSPHRASE_MAX_NAME_SIZE);
    REQUIRE(GetMasterPassphraseDefaultName());
    CHECK(strcmp(GetMasterPassphraseDefaultName(), MASTER_PASSPHRASE_DEFAULT_NAME) == 0);
    REQUIRE(GetKernelKeyType());
    CHECK(strcmp(GetKernelKeyType(), KERNEL_KEY_TYPE) == 0);
}

// the getters describe the formats the library actually produces
TEST_CASE(ConstantGettersMatchOutputLayouts)
{
    CHECK(GetAesGcmCiphertextSize(0) == GetAesGcmIvSize() + GetAesGcmTagSize());
    CHECK(GetEnvelopeSize(0, publicKey) == GetPKeySize(publicKey) + GetAesGcmIvSize() + GetAesGcmTagSize());

    const char *keys[] = {publicKey};
    const char *addresses[] = {address};
    int onionLen = -1;
    const unsigned char *onion = SealOnion((const unsigned char *)plaintext, plaintextLen, keys, addresses, 1, onionLen);
    REQUIRE(onion);
    CHECK(onionLen == (int)DecodeOnionSize(onion) + GetOnionHeaderSize());
    CHECK(DecodeOnionSize(onion) <= (unsigned int)GetMaxOnionEnvelopeSize());
    FreeOnion(onion);
}

TEST_CASE(OpenSslVersion)
{
    const char *version = GetOpenSslVersion();
    REQUIRE(version);
    CHECK(strncmp(version, "OpenSSL", 7) == 0);
    // reports the libcrypto actually loaded, not the headers the library was compiled against
    CHECK(strcmp(version, OpenSSL_version(OPENSSL_VERSION)) == 0);
}

TEST_CASE(LibraryVersion)
{
    const char *version = GetLibraryVersion();
    REQUIRE(version);
    // the version in CMakeLists.txt, which also names the shared library file
    CHECK(strcmp(version, LIBAENIGMA_TEST_EXPECTED_VERSION) == 0);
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
    // run under LIBAENIGMA_ENABLE_SANITIZERS to catch leaks in context setup/teardown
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

TEST_CASE(ContextCreationFailsWithInvalidKey)
{
    // a context whose key failed to load must not be returned (it would fail later, or worse,
    // run with an uninitialised key); a null context is safely rejected by every API function
    CHECK(!ContextPtr(CreateAsymmetricEncryptionContext(invalidPublicKey)));
    CHECK(!ContextPtr(CreateAsymmetricEncryptionContext("")));
    CHECK(!ContextPtr(CreateAsymmetricDecryptionContext(invalidPrivateKey, privateKeyPassphrase)));
    CHECK(!ContextPtr(CreateAsymmetricDecryptionContext(privateKey, "wrong passphrase")));
    CHECK(!ContextPtr(CreateAsymmetricDecryptionContext(publicKey, nullptr)));
    CHECK(!ContextPtr(CreateSignatureContext(invalidPrivateKey, privateKeyPassphrase)));
    CHECK(!ContextPtr(CreateSignatureContext(privateKey, "wrong passphrase")));
    CHECK(!ContextPtr(CreateVerificationContext(invalidPublicKey)));
}

TEST_CASE(ContextCreationFailsWithoutPassphraseForEncryptedKey)
{
    // no master passphrase created in this process
    CHECK(!ContextPtr(CreateAsymmetricDecryptionContext(privateKey)));
    CHECK(!ContextPtr(CreateSignatureContext(privateKey)));
    CHECK(!ContextPtr(CreateAsymmetricDecryptionContextFromFile(privateKeyFile)));
}

TEST_CASE(ContextCreationFailsWithMissingKeyFile)
{
    const char *missing = LIBAENIGMA_TEST_DATA_DIR "/does-not-exist.pem";
    CHECK(!ContextPtr(CreateAsymmetricEncryptionContextFromFile(missing)));
    CHECK(!ContextPtr(CreateAsymmetricDecryptionContextFromFile(missing, privateKeyPassphrase)));
    CHECK(!ContextPtr(CreateSignatureContextFromFile(missing, privateKeyPassphrase)));
    CHECK(!ContextPtr(CreateVerificationContextFromFile(missing)));
}

TEST_CASE(ContextCreationFailsWithNullKey)
{
    CHECK(!ContextPtr(CreateSymmetricEncryptionContext(nullptr)));
    CHECK(!ContextPtr(CreateSymmetricDecryptionContext(nullptr)));
    CHECK(!ContextPtr(CreateAsymmetricEncryptionContext(nullptr)));
    CHECK(!ContextPtr(CreateAsymmetricDecryptionContext(nullptr, privateKeyPassphrase)));
    CHECK(!ContextPtr(CreateSignatureContext(nullptr, privateKeyPassphrase)));
    CHECK(!ContextPtr(CreateVerificationContext(nullptr)));
    CHECK(!ContextPtr(CreateAsymmetricEncryptionContextFromFile(nullptr)));
    CHECK(!ContextPtr(CreateAsymmetricDecryptionContextFromFile(nullptr, privateKeyPassphrase)));
    CHECK(!ContextPtr(CreateSignatureContextFromFile(nullptr, privateKeyPassphrase)));
    CHECK(!ContextPtr(CreateVerificationContextFromFile(nullptr)));
}

TEST_CASE(ContextCreationSucceedsWithValidKeys)
{
    CHECK(ContextPtr(CreateSymmetricEncryptionContext(symmetricKey)));
    CHECK(ContextPtr(CreateSymmetricDecryptionContext(symmetricKey)));
    CHECK(ContextPtr(CreateAsymmetricEncryptionContext(publicKey)));
    CHECK(ContextPtr(CreateAsymmetricDecryptionContext(privateKey, privateKeyPassphrase)));
    CHECK(ContextPtr(CreateAsymmetricDecryptionContext(otherPrivateKey)));
    CHECK(ContextPtr(CreateSignatureContext(privateKey, privateKeyPassphrase)));
    CHECK(ContextPtr(CreateVerificationContext(publicKey)));
    CHECK(ContextPtr(CreateAsymmetricDecryptionContextFromFile(privateKeyFile, privateKeyPassphrase)));
    CHECK(ContextPtr(CreateSignatureContextFromFile(privateKeyFile, privateKeyPassphrase)));
}

TEST_CASE(KeyLoadingNeverPromptsForPassphrase)
{
    // an encrypted private key given where a public key is expected, or a private key with no
    // passphrase available, must fail without falling back to OpenSSL's interactive prompt
    std::string prompted = CaptureStderrWithoutTerminal([] {
        CHECK(!ContextPtr(CreateVerificationContext(privateKey)));
        CHECK(!ContextPtr(CreateAsymmetricEncryptionContext(privateKey)));
        CHECK(!ContextPtr(CreateVerificationContextFromFile(privateKeyFile)));
        CHECK(!ContextPtr(CreateAsymmetricEncryptionContextFromFile(privateKeyFile)));
        CHECK(GetPKeySize(privateKey) == -1);
        CHECK(GetEnvelopeSize(plaintextLen, privateKey) == -1);
        CHECK(GetSignedDataSize(plaintextLen, privateKey) == -1);

        const char *keys[] = {privateKey};
        const char *addresses[] = {address};
        int onionLength = 0;
        CHECK(!OnionPtr(SealOnion(plaintext, plaintextLen, keys, addresses, 1, onionLength)));

        CHECK(!ContextPtr(CreateAsymmetricDecryptionContext(privateKey)));
        CHECK(!ContextPtr(CreateSignatureContextFromFile(privateKeyFile)));
    });

    CHECK(prompted.empty());
    if (!prompted.empty())
    {
        std::cerr << "    unexpected stderr output: " << prompted << "\n";
    }
}

TEST_CASE(NullInputWithNonZeroLengthIsRejected)
{
    // a null input pointer with a non-zero length must never be read as (uninitialised) data
    ContextPtr contexts[] = {
        ContextPtr(CreateSymmetricEncryptionContext(symmetricKey)),
        ContextPtr(CreateSymmetricDecryptionContext(symmetricKey)),
        ContextPtr(CreateAsymmetricEncryptionContext(publicKey)),
        ContextPtr(CreateAsymmetricDecryptionContext(privateKey, privateKeyPassphrase)),
        ContextPtr(CreateSignatureContext(privateKey, privateKeyPassphrase)),
        ContextPtr(CreateVerificationContext(publicKey)),
    };

    for (ContextPtr &ctx : contexts)
    {
        REQUIRE(ctx);
        for (unsigned int len : {1u, 64u, 300u})
        {
            int outLen = 0;
            CHECK(!Run(ctx.get(), nullptr, len, outLen));
            CHECK(outLen == -1);
            CHECK(!RunEx(ctx.get(), nullptr, len));
        }
    }

    CHECK(!RunVerification(contexts[5].get(), nullptr, signedDatalen));

    // the contexts must still work afterwards
    Bytes out;
    CHECK(RunCopy(contexts[1].get(), symmetricCiphertext, symmetricCipherLen, out));
    CHECK(out == ToBytes(plaintext, plaintextLen));
    CHECK(RunVerification(contexts[5].get(), signedData, signedDatalen));
}

TEST_CASE(NullInputWithZeroLengthIsEmptyInput)
{
    ContextPtr enc(CreateSymmetricEncryptionContext(symmetricKey));
    ContextPtr dec(CreateSymmetricDecryptionContext(symmetricKey));
    REQUIRE(enc);
    REQUIRE(dec);

    Bytes ciphertext, decrypted;
    CHECK(RunCopy(enc.get(), nullptr, 0, ciphertext));
    CHECK(ciphertext.size() == IV_SIZE + TAG_SIZE);
    CHECK(RunCopy(dec.get(), ciphertext, decrypted));
    CHECK(decrypted.empty());
}

TEST_CASE(InputLargerThanIntMaxIsRejectedBeforeReading)
{
    // OpenSSL takes int lengths; the length check must come before the input is copied
    ContextPtr ctx(CreateSymmetricEncryptionContext(symmetricKey));
    REQUIRE(ctx);
    Bytes small = Pattern(16);

    for (unsigned int len : {0x80000000u, 0xFFFFFFFFu})
    {
        int outLen = 0;
        CHECK(!Run(ctx.get(), small.data(), len, outLen));
        CHECK(outLen == -1);
    }

    Bytes out;
    CHECK(RunCopy(ctx.get(), plaintext, plaintextLen, out));
}
