#include "TestFramework.hh"
#include "TestUtils.hh"
#include "TestData.hh"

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
