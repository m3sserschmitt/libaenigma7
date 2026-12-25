// SPDX-License-Identifier: MIT
// Copyright (c) 2022-2026 Romulus-Emanuel Ruja <romulus.ruja@aenigma.ro>

#include "TestFramework.hh"
#include "TestUtils.hh"
#include "TestData.hh"
#include "cryptography/Constants.hh"

#include "TestKeys.hh"

#include <atomic>
#include <cstring>
#include <thread>
#include <vector>

// only for the KEY_SPEC_THREAD_KEYRING constant; see KernelKeys.cc for the extern "C"
extern "C"
{
#include <keyutils.h>
}

// The master passphrase lives in the kernel keyring (thread keyring, optionally linked to
// the user's persistent keyring). Each test runs in its own process, so state does not leak
// between tests; tests skip when the environment does not provide the needed keyring.

static const char *const TestPassphraseName = "AenigmaTestMasterPassphrase";

static void CreateMasterPassphraseOrSkip(const char *passphrase)
{
    REQUIRE(SetMasterPassphraseName(TestPassphraseName));
    if (CreateMasterPassphrase(passphrase) < 0)
    {
        SKIP_WITHOUT_KEYRING("kernel thread keyring not available");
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
        SKIP_WITHOUT_KEYRING("persistent kernel keyring not available");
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

TEST_CASE(MasterPassphraseNameGetter)
{
    // each test runs in its own process, so the name starts as the default
    char name[MASTER_PASSPHRASE_MAX_NAME_SIZE + 1];
    CHECK(GetMasterPassphraseName(name, sizeof(name)) == (int)strlen(MASTER_PASSPHRASE_DEFAULT_NAME));
    CHECK(strcmp(name, MASTER_PASSPHRASE_DEFAULT_NAME) == 0);

    REQUIRE(SetMasterPassphraseName(TestPassphraseName));
    CHECK(GetMasterPassphraseName(name, sizeof(name)) == (int)strlen(TestPassphraseName));
    CHECK(strcmp(name, TestPassphraseName) == 0);

    // the longest name fits in GetMasterPassphraseMaxNameSize() + 1 bytes
    std::string longest(MASTER_PASSPHRASE_MAX_NAME_SIZE, 'n');
    REQUIRE(SetMasterPassphraseName(longest.c_str()));
    CHECK(GetMasterPassphraseName(name, GetMasterPassphraseMaxNameSize() + 1) == MASTER_PASSPHRASE_MAX_NAME_SIZE);
    CHECK(longest == name);
}

TEST_CASE(MasterPassphraseNameGetterWhileAnotherThreadSetsIt)
{
    // the reader always sees one whole name, never a mix of two (TSan checks the locking)
    const std::string first(100, 'a'), second(10, 'b');
    REQUIRE(SetMasterPassphraseName(first.c_str()));
    std::atomic<bool> stop(false);
    std::thread writer([&] {
        for (int i = 0; i < 2000; i++)
        {
            SetMasterPassphraseName((i % 2 ? first : second).c_str());
        }
        stop = true;
    });

    bool onlyWholeNames = true;
    char name[MASTER_PASSPHRASE_MAX_NAME_SIZE + 1];
    while (!stop)
    {
        int len = GetMasterPassphraseName(name, sizeof(name));
        onlyWholeNames = onlyWholeNames && ((len == 100 && first == name) || (len == 10 && second == name));
    }
    writer.join();
    CHECK(onlyWholeNames);
}

TEST_CASE(MasterPassphraseNameGetterRejectsSmallBuffer)
{
    REQUIRE(SetMasterPassphraseName("abcd"));

    // no room for the terminator: -1, and the buffer is not touched
    char name[8];
    memset(name, 'x', sizeof(name));
    CHECK(GetMasterPassphraseName(name, 4) == -1);
    for (char c : name)
    {
        CHECK(c == 'x');
    }
    CHECK(GetMasterPassphraseName(name, 0) == -1);
    CHECK(GetMasterPassphraseName(nullptr, sizeof(name)) == -1);

    CHECK(GetMasterPassphraseName(name, 5) == 4);
    CHECK(strcmp(name, "abcd") == 0);
}

TEST_CASE(RejectedMasterPassphraseNameKeepsPreviousName)
{
    CreateMasterPassphraseOrSkip(privateKeyPassphrase);

    std::string tooLong(MASTER_PASSPHRASE_MAX_NAME_SIZE + 1, 'n');
    CHECK(!SetMasterPassphraseName(tooLong.c_str()));
    CHECK(!SetMasterPassphraseName(""));
    CHECK(SearchMasterPassphrase() > 0);
    char name[MASTER_PASSPHRASE_MAX_NAME_SIZE + 1];
    CHECK(GetMasterPassphraseName(name, sizeof(name)) == (int)strlen(TestPassphraseName));
    CHECK(strcmp(name, TestPassphraseName) == 0);

    RemoveMasterPassphrase();
}

static bool DecryptsWithMasterPassphrase()
{
    ContextPtr ctx(CreateAsymmetricDecryptionContext(privateKey));
    int outLen = 0;
    return ctx && Run(ctx.get(), asymmetricCiphertext, asymmetricCipherLen, outLen) && outLen == (int)plaintextLen;
}

TEST_CASE(FailedSearchKeepsMasterPassphrase)
{
    CreateMasterPassphraseOrSkip(privateKeyPassphrase);

    REQUIRE(SetMasterPassphraseName("AenigmaTestNoSuchPassphrase"));
    CHECK(SearchMasterPassphrase() < 0);
    CHECK(SearchPersistentMasterPassphrase() < 0);
    CHECK(DecryptsWithMasterPassphrase());

    // the handle still names the created key, so removal does not leave it in the keyring
    CHECK(RemoveMasterPassphrase());
    REQUIRE(SetMasterPassphraseName(TestPassphraseName));
    CHECK(SearchMasterPassphrase() < 0);
}

TEST_CASE(FailedCreateKeepsMasterPassphrase)
{
    CreateMasterPassphraseOrSkip(privateKeyPassphrase);

    CHECK(CreateMasterPassphrase("") < 0);
    std::string tooLong(GetKernelKeyMaxSize() + 1, 'p');
    CHECK(CreatePersistentMasterPassphrase(tooLong.c_str()) < 0);
    CHECK(DecryptsWithMasterPassphrase());

    RemoveMasterPassphrase();
}

TEST_CASE(OtherThreadsDoNotDisturbMasterPassphrase)
{
    CreateMasterPassphraseOrSkip(privateKeyPassphrase);

    // the key lives in this thread's keyring: another thread can neither find nor use it, and its
    // failed attempts must not reset this thread's handle
    int otherSearch = 0;
    bool otherDecrypted = true;
    std::thread([&] {
        otherSearch = SearchMasterPassphrase();
        otherDecrypted = DecryptsWithMasterPassphrase();
    }).join();

    CHECK(otherSearch < 0);
    CHECK(!otherDecrypted);
    CHECK(DecryptsWithMasterPassphrase());

    RemoveMasterPassphrase();
}

TEST_CASE(EachThreadUsesItsOwnMasterPassphrase)
{
    CreateMasterPassphraseOrSkip(privateKeyPassphrase);

    // the name is shared: another thread creates its own key under the name set here and uses
    // it, while this thread keeps using its own
    bool otherCreated = false;
    bool otherUsesSharedName = false;
    bool otherDecrypted = true;
    bool otherRemoved = false;
    std::thread([&] {
        int handle = CreateMasterPassphrase("wrong master passphrase");
        otherCreated = handle > 0;
        otherUsesSharedName = SearchKernelKey(TestPassphraseName, KEY_SPEC_THREAD_KEYRING) == handle;
        otherDecrypted = DecryptsWithMasterPassphrase();
        otherRemoved = RemoveMasterPassphrase();
    }).join();

    CHECK(otherCreated);
    CHECK(otherUsesSharedName);
    CHECK(!otherDecrypted);
    CHECK(otherRemoved);
    CHECK(DecryptsWithMasterPassphrase());

    RemoveMasterPassphrase();
}

TEST_CASE(NamedFunctionsLeaveSharedNameUnchanged)
{
    REQUIRE(SetMasterPassphraseName(TestPassphraseName));
    const char *ownName = "AenigmaTestNamedPassphrase";

    int handle = CreateNamedMasterPassphrase(ownName, privateKeyPassphrase);
    if (handle < 0)
    {
        SKIP_WITHOUT_KEYRING("kernel thread keyring not available");
    }

    // the named key is this thread's master passphrase now, and can be found by its name...
    CHECK(DecryptsWithMasterPassphrase());
    CHECK(SearchNamedMasterPassphrase(ownName) == handle);
    // ...while the shared name still names nothing
    CHECK(SearchMasterPassphrase() < 0);

    // a key under the shared name is unaffected by the named one
    int shared = CreateMasterPassphrase("wrong master passphrase");
    CHECK(shared > 0);
    CHECK(shared != handle);
    CHECK(!DecryptsWithMasterPassphrase());
    CHECK(SearchNamedMasterPassphrase(ownName) == handle);
    CHECK(DecryptsWithMasterPassphrase());

    CHECK(RemoveMasterPassphrase());
    CHECK(SearchNamedMasterPassphrase(ownName) < 0);
    CHECK(SearchMasterPassphrase() == shared);
    CHECK(RemoveMasterPassphrase());
}

TEST_CASE(NamedFunctionsRejectInvalidArguments)
{
    CreateMasterPassphraseOrSkip(privateKeyPassphrase);

    std::string tooLongName(MASTER_PASSPHRASE_MAX_NAME_SIZE + 1, 'n');
    std::string tooLongPassphrase(GetKernelKeyMaxSize() + 1, 'p');
    for (const char *name : {(const char *)nullptr, "", tooLongName.c_str()})
    {
        CHECK(CreateNamedMasterPassphrase(name, privateKeyPassphrase) < 0);
        CHECK(CreateNamedPersistentMasterPassphrase(name, privateKeyPassphrase) < 0);
        CHECK(SearchNamedMasterPassphrase(name) < 0);
        CHECK(SearchNamedPersistentMasterPassphrase(name) < 0);
    }
    for (const char *passphrase : {(const char *)nullptr, "", tooLongPassphrase.c_str()})
    {
        CHECK(CreateNamedMasterPassphrase("AenigmaTestNamedPassphrase", passphrase) < 0);
        CHECK(CreateNamedPersistentMasterPassphrase("AenigmaTestNamedPassphrase", passphrase) < 0);
    }
    CHECK(SearchNamedMasterPassphrase("AenigmaTestNoSuchPassphrase") < 0);

    // none of the failures replaced this thread's master passphrase
    CHECK(DecryptsWithMasterPassphrase());
    RemoveMasterPassphrase();
}

TEST_CASE(ThreadsKeepDifferentPersistentPassphrasesByName)
{
    // two threads at once, each with its own persistent passphrase under its own name: with the
    // shared name they would race, and the second create would overwrite the first key
    const int Threads = 2;
    std::string names[Threads], passphrases[Threads], privatePems[Threads], publicPems[Threads];
    for (int i = 0; i < Threads; i++)
    {
        names[i] = "AenigmaTestNamedPersistent" + std::to_string(i);
        passphrases[i] = "persistent passphrase " + std::to_string(i);
        REQUIRE(ReencryptPrivateKey(privateKey, privateKeyPassphrase, passphrases[i], privatePems[i], publicPems[i]));
    }

    std::atomic<bool> start(false);
    int handles[Threads] = {-1, -1};
    bool decrypted[Threads] = {false, false};
    bool foundOther[Threads] = {false, false};
    std::vector<std::thread> threads;
    for (int i = 0; i < Threads; i++)
    {
        threads.emplace_back([&, i] {
            while (not start.load())
            {
                std::this_thread::yield();
            }
            handles[i] = CreateNamedPersistentMasterPassphrase(names[i].c_str(), passphrases[i].c_str());
            ContextPtr ctx(CreateAsymmetricDecryptionContext(privatePems[i].c_str()));
            decrypted[i] = ctx != nullptr;
        });
    }
    start = true;
    for (std::thread &thread : threads)
    {
        thread.join();
    }

    if (handles[0] < 0 and handles[1] < 0)
    {
        SKIP_WITHOUT_KEYRING("persistent kernel keyring not available");
    }

    // the persistent keyring is shared: each thread's key is visible to the other by name
    bool removed[Threads] = {false, false};
    std::thread([&] {
        for (int i = 0; i < Threads; i++)
        {
            foundOther[i] = SearchNamedPersistentMasterPassphrase(names[i].c_str()) == handles[i];
        }
        // persistent keys outlive the process: remove both
        for (int i = 0; i < Threads; i++)
        {
            removed[i] = RemoveNamedPersistentMasterPassphrase(names[i].c_str());
        }
    }).join();

    for (int i = 0; i < Threads; i++)
    {
        CHECK(handles[i] > 0);
        CHECK(decrypted[i]);
        CHECK(foundOther[i]);
        CHECK(removed[i]);
    }
    CHECK(handles[0] != handles[1]);
}

TEST_CASE(RemoveNamedRemovesOnlyThatKey)
{
    const char *first = "AenigmaTestNamedPassphrase1";
    const char *second = "AenigmaTestNamedPassphrase2";

    int firstHandle = CreateNamedMasterPassphrase(first, "wrong master passphrase");
    if (firstHandle < 0)
    {
        SKIP_WITHOUT_KEYRING("kernel thread keyring not available");
    }
    int secondHandle = CreateNamedMasterPassphrase(second, privateKeyPassphrase);
    REQUIRE(secondHandle > 0);

    // removing another key leaves this thread's master passphrase (the second) in place
    CHECK(RemoveNamedMasterPassphrase(first));
    CHECK(SearchNamedMasterPassphrase(first) < 0);
    CHECK(DecryptsWithMasterPassphrase());
    CHECK(SearchNamedMasterPassphrase(second) == secondHandle);

    // removing the thread's own master passphrase leaves it without one
    CHECK(RemoveNamedMasterPassphrase(second));
    CHECK(SearchNamedMasterPassphrase(second) < 0);
    CHECK(!DecryptsWithMasterPassphrase());
    CHECK(!RemoveMasterPassphrase());

    // nothing left to remove, and invalid names
    CHECK(!RemoveNamedMasterPassphrase(first));
    std::string tooLong(MASTER_PASSPHRASE_MAX_NAME_SIZE + 1, 'n');
    for (const char *name : {(const char *)nullptr, "", tooLong.c_str()})
    {
        CHECK(!RemoveNamedMasterPassphrase(name));
        CHECK(!RemoveNamedPersistentMasterPassphrase(name));
    }
}

TEST_CASE(RemoveNamedDoesNotChangeTheThreadsPassphraseFirst)
{
    // a search would make the found key this thread's master passphrase; a named remove must not
    CreateMasterPassphraseOrSkip(privateKeyPassphrase);
    const char *other = "AenigmaTestNamedPassphrase";
    int current = SearchMasterPassphrase();
    REQUIRE(current > 0);

    // creating the other key makes it current; searching the shared name makes ours current again
    CHECK(CreateNamedMasterPassphrase(other, "wrong master passphrase") > 0);
    REQUIRE(SearchMasterPassphrase() == current);

    CHECK(RemoveNamedMasterPassphrase(other));
    CHECK(DecryptsWithMasterPassphrase());
    CHECK(RemoveMasterPassphrase());
}
