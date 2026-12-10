#include "TestFramework.hh"
#include "TestUtils.hh"
#include "TestData.hh"
#include "cryptography/Constants.hh"

#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>

// The master passphrase lives in the kernel keyring (thread keyring, optionally linked to
// the user's persistent keyring). Each test runs in its own process, so state does not leak
// between tests; tests skip when the environment does not provide the needed keyring.

static const char *const TestPassphraseName = "AenigmaTestMasterPassphrase";

static void CreateMasterPassphraseOrSkip(const char *passphrase)
{
    REQUIRE(SetMasterPassphraseName(TestPassphraseName));
    if (CreateMasterPassphrase(passphrase) < 0)
    {
        SKIP("kernel thread keyring not available");
    }
}

TEST_CASE(MasterPassphraseCreateSearchRemove)
{
    CreateMasterPassphraseOrSkip(privateKeyPassphrase);

    int found = SearchMasterPassphrase();
    CHECK(found > 0);
    CHECK(RemoveMasterPassphrase());
    CHECK(SearchMasterPassphrase() < 0);
}

TEST_CASE(MasterPassphraseDecryptsPrivateKey)
{
    CreateMasterPassphraseOrSkip(privateKeyPassphrase);

    ContextPtr ctx(CreateAsymmetricDecryptionContext(privateKey));
    REQUIRE(ctx);
    Bytes out;
    CHECK(RunCopy(ctx.get(), asymmetricCiphertext, asymmetricCipherLen, out));
    CHECK(out == ToBytes(plaintext, plaintextLen));

    ContextPtr fromFile(CreateAsymmetricDecryptionContextFromFile(privateKeyFile));
    REQUIRE(fromFile);
    CHECK(RunCopy(fromFile.get(), asymmetricCiphertext, asymmetricCipherLen, out));
    CHECK(out == ToBytes(plaintext, plaintextLen));

    RemoveMasterPassphrase();
}

TEST_CASE(MasterPassphraseSigns)
{
    CreateMasterPassphraseOrSkip(privateKeyPassphrase);

    ContextPtr ctx(CreateSignatureContext(privateKey));
    REQUIRE(ctx);
    Bytes out;
    CHECK(RunCopy(ctx.get(), plaintext, plaintextLen, out));
    CHECK(out == ToBytes(signedData, signedDatalen));

    ContextPtr fromFile(CreateSignatureContextFromFile(privateKeyFile));
    REQUIRE(fromFile);
    CHECK(RunCopy(fromFile.get(), plaintext, plaintextLen, out));
    CHECK(out == ToBytes(signedData, signedDatalen));

    RemoveMasterPassphrase();
}

TEST_CASE(ExplicitPassphraseTakesPrecedenceOverMasterPassphrase)
{
    CreateMasterPassphraseOrSkip("wrong master passphrase");

    ContextPtr ctx(CreateAsymmetricDecryptionContext(privateKey, privateKeyPassphrase));
    REQUIRE(ctx);
    Bytes out;
    CHECK(RunCopy(ctx.get(), asymmetricCiphertext, asymmetricCipherLen, out));

    RemoveMasterPassphrase();
}

TEST_CASE(WrongMasterPassphraseFails)
{
    CreateMasterPassphraseOrSkip("wrong master passphrase");

    ContextPtr ctx(CreateAsymmetricDecryptionContext(privateKey));
    int outLen = 0;
    CHECK(!Run(ctx.get(), asymmetricCiphertext, asymmetricCipherLen, outLen));
    CHECK(outLen == -1);

    RemoveMasterPassphrase();
}

TEST_CASE(EncryptedKeyWithoutAnyPassphraseFails)
{
    // no master passphrase created in this process
    ContextPtr ctx(CreateAsymmetricDecryptionContext(privateKey));
    int outLen = 0;
    CHECK(!Run(ctx.get(), asymmetricCiphertext, asymmetricCipherLen, outLen));
    CHECK(outLen == -1);
}

TEST_CASE(MasterPassphraseNoLongerUsableAfterRemoval)
{
    CreateMasterPassphraseOrSkip(privateKeyPassphrase);
    CHECK(RemoveMasterPassphrase());

    ContextPtr ctx(CreateAsymmetricDecryptionContext(privateKey));
    int outLen = 0;
    CHECK(!Run(ctx.get(), asymmetricCiphertext, asymmetricCipherLen, outLen));
    CHECK(outLen == -1);
}

TEST_CASE(PersistentMasterPassphrase)
{
    REQUIRE(SetMasterPassphraseName(TestPassphraseName));
    if (CreatePersistentMasterPassphrase(privateKeyPassphrase) < 0)
    {
        SKIP("persistent kernel keyring not available");
    }

    CHECK(SearchPersistentMasterPassphrase() > 0);

    ContextPtr ctx(CreateSignatureContext(privateKey));
    REQUIRE(ctx);
    Bytes out;
    CHECK(RunCopy(ctx.get(), plaintext, plaintextLen, out));
    CHECK(out == ToBytes(signedData, signedDatalen));

    CHECK(RemoveMasterPassphrase());
}

TEST_CASE(MasterPassphraseNullArgumentsAreRejected)
{
    CHECK(!SetMasterPassphraseName(nullptr));
    CHECK(CreateMasterPassphrase(nullptr) < 0);
    CHECK(CreatePersistentMasterPassphrase(nullptr) < 0);
}

// PEM encodes a freshly generated key: the private one encrypted with passphrase, plus its public one
static bool GenerateEncryptedKeyPair(const std::string &passphrase, std::string &privatePem, std::string &publicPem)
{
    EVP_PKEY *pkey = EVP_RSA_gen(2048);
    if (!pkey)
    {
        return false;
    }

    auto toString = [](BIO *bio) {
        char *data = nullptr;
        long len = BIO_get_mem_data(bio, &data);
        return std::string(data, len);
    };

    BIO *privateBio = BIO_new(BIO_s_mem());
    BIO *publicBio = BIO_new(BIO_s_mem());
    bool ok = privateBio && publicBio &&
              PEM_write_bio_PrivateKey(privateBio, pkey, EVP_aes_256_cbc(),
                                       (const unsigned char *)passphrase.data(), (int)passphrase.size(), nullptr, nullptr) == 1 &&
              PEM_write_bio_PUBKEY(publicBio, pkey) == 1;
    if (ok)
    {
        privatePem = toString(privateBio);
        publicPem = toString(publicBio);
    }

    BIO_free(privateBio);
    BIO_free(publicBio);
    EVP_PKEY_free(pkey);
    return ok;
}

TEST_CASE(MaxLengthMasterPassphraseDecryptsPrivateKey)
{
    // the longest passphrase the keyring accepts goes through the OpenSSL callback intact
    std::string passphrase(GetKernelKeyMaxSize(), '\0');
    for (size_t i = 0; i < passphrase.size(); i++)
    {
        passphrase[i] = (char)('a' + i % 26);
    }

    std::string privatePem, publicPem;
    REQUIRE(GenerateEncryptedKeyPair(passphrase, privatePem, publicPem));
    CreateMasterPassphraseOrSkip(passphrase.c_str());

    ContextPtr encrypt(CreateAsymmetricEncryptionContext(publicPem.c_str()));
    REQUIRE(encrypt);
    Bytes ciphertext;
    REQUIRE(RunCopy(encrypt.get(), plaintext, plaintextLen, ciphertext));

    ContextPtr decrypt(CreateAsymmetricDecryptionContext(privatePem.c_str()));
    REQUIRE(decrypt);
    Bytes out;
    CHECK(RunCopy(decrypt.get(), ciphertext.data(), (unsigned int)ciphertext.size(), out));
    CHECK(out == ToBytes(plaintext, plaintextLen));

    RemoveMasterPassphrase();
}

TEST_CASE(OverlongMasterPassphraseIsRejected)
{
    // one byte past the limit must fail, not be stored truncated to the first GetKernelKeyMaxSize() bytes
    REQUIRE(SetMasterPassphraseName(TestPassphraseName));
    std::string passphrase(GetKernelKeyMaxSize() + 1, 'p');
    CHECK(CreateMasterPassphrase(passphrase.c_str()) < 0);
    CHECK(CreatePersistentMasterPassphrase(passphrase.c_str()) < 0);
    CHECK(SearchMasterPassphrase() < 0);
}

TEST_CASE(EmptyMasterPassphraseIsRejected)
{
    REQUIRE(SetMasterPassphraseName(TestPassphraseName));
    CHECK(CreateMasterPassphrase("") < 0);
    CHECK(CreatePersistentMasterPassphrase("") < 0);
}

TEST_CASE(MasterPassphraseNameLengthLimits)
{
    std::string name(MASTER_PASSPHRASE_MAX_NAME_SIZE, 'n');
    CHECK(SetMasterPassphraseName(name.c_str()));

    // one byte past the limit must fail, not silently select a different (truncated) name
    name.push_back('n');
    CHECK(!SetMasterPassphraseName(name.c_str()));

    CHECK(!SetMasterPassphraseName(""));
}

TEST_CASE(RejectedMasterPassphraseNameKeepsPreviousName)
{
    CreateMasterPassphraseOrSkip(privateKeyPassphrase);

    std::string tooLong(MASTER_PASSPHRASE_MAX_NAME_SIZE + 1, 'n');
    CHECK(!SetMasterPassphraseName(tooLong.c_str()));
    CHECK(!SetMasterPassphraseName(""));
    CHECK(SearchMasterPassphrase() > 0);

    RemoveMasterPassphrase();
}
