// SPDX-License-Identifier: MIT
// Copyright (c) 2022-2026 Romulus-Emanuel Ruja <romulus.ruja@aenigma.ro>

#include "TestFramework.hh"
#include "TestUtils.hh"
#include "TestData.hh"
#include "TestKeys.hh"
#include "cryptography/Constants.hh"

#include <atomic>
#include <cstring>
#include <openssl/rand.h>
#include <thread>

// Many threads use the library at the same time, each with its own keys, its own contexts and its
// own master passphrase (in its own thread keyring); every result is checked. Run it under
// ThreadSanitizer (LIBAENIGMA_ENABLE_TSAN) to also catch data races that happen not to corrupt results.

static const int ThreadCount = 8;
static const int Iterations = 20;
static const char *const ConcurrencyPassphraseName = "AenigmaTestConcurrencyPassphrase";

namespace
{
    enum class ThreadResult
    {
        Passed,
        NoKeyring,
        Failed
    };

    struct ThreadOutcome
    {
        ThreadResult result = ThreadResult::Failed;
        std::string failure; // first failed step
    };

    struct ThreadKeys
    {
        std::string passphrase;
        std::string privatePem;
        std::string publicPem;
        unsigned char symmetricKey[SYMMETRIC_KEY_SIZE];
    };

    bool RoundTrip(CryptoContext *forward, CryptoContext *backward, const Bytes &plaintext)
    {
        Bytes transformed, restored;
        return RunCopy(forward, plaintext, transformed) and transformed != plaintext and
               RunCopy(backward, transformed, restored) and restored == plaintext;
    }

    // Runs in its own thread; only reads keys and writes outcome, so the test checks results after join.
    void Worker(int index, const ThreadKeys &keys, std::atomic<bool> &start, ThreadOutcome &outcome)
    {
        auto fail = [&](const char *step) {
            outcome.result = ThreadResult::Failed;
            outcome.failure = step;
        };

        while (not start.load())
        {
            std::this_thread::yield();
        }

        // concurrent, identical name changes exercise the shared name's mutex without changing it
        if (not SetMasterPassphraseName(ConcurrencyPassphraseName))
        {
            return fail("SetMasterPassphraseName");
        }
        if (CreateMasterPassphrase(keys.passphrase.c_str()) < 0)
        {
            outcome.result = ThreadResult::NoKeyring;
            return;
        }

        // the private keys are encrypted: without an explicit passphrase they need this thread's master passphrase
        ContextPtr asymmetricEnc(CreateAsymmetricEncryptionContext(keys.publicPem.c_str()));
        ContextPtr asymmetricDec(CreateAsymmetricDecryptionContext(keys.privatePem.c_str()));
        ContextPtr sign(CreateSignatureContext(keys.privatePem.c_str()));
        ContextPtr verify(CreateVerificationContext(keys.publicPem.c_str()));
        ContextPtr symmetricEnc(CreateSymmetricEncryptionContext(keys.symmetricKey));
        ContextPtr symmetricDec(CreateSymmetricDecryptionContext(keys.symmetricKey));
        if (not asymmetricEnc or not asymmetricDec or not sign or not verify or not symmetricEnc or not symmetricDec)
        {
            return fail("creating contexts");
        }

        for (int i = 0; i < Iterations; i++)
        {
            Bytes plaintext = Pattern(64 + 16 * index + i);

            if (not RoundTrip(symmetricEnc.get(), symmetricDec.get(), plaintext))
            {
                return fail("symmetric round trip");
            }
            if (not RoundTrip(asymmetricEnc.get(), asymmetricDec.get(), plaintext))
            {
                return fail("asymmetric round trip");
            }

            Bytes signedData;
            if (not RunCopy(sign.get(), plaintext, signedData) or
                not RunVerification(verify.get(), signedData.data(), (unsigned int)signedData.size()))
            {
                return fail("sign and verify");
            }

            const char *onionKeys[] = {keys.publicPem.c_str()};
            const char *onionAddresses[] = {address};
            int onionLen = 0;
            OnionPtr onion(SealOnion(plaintext.data(), (unsigned int)plaintext.size(), onionKeys, onionAddresses, 1, onionLen));
            int unsealedLen = 0;
            const unsigned char *unsealed = onion ? UnsealOnionEx(asymmetricDec.get(), onion.get(), onionLen, unsealedLen) : nullptr;
            if (not unsealed or unsealedLen != (int)(ADDRESS_SIZE + plaintext.size()) or
                memcmp(unsealed + ADDRESS_SIZE, plaintext.data(), plaintext.size()) != 0)
            {
                return fail("onion round trip");
            }
        }

        RemoveMasterPassphrase();
        outcome.result = ThreadResult::Passed;
    }
}

TEST_CASE(ConcurrentThreadsWithOwnKeysAndMasterPassphrases)
{
    // the three fixture key pairs, each re-encrypted under the thread's own master passphrase: threads
    // use different keys, and every thread a different passphrase (generating RSA keys is too slow)
    const char *const privateKeys[] = {privateKey, privateKey2, otherPrivateKey};
    const char *const privateKeyPassphrases[] = {privateKeyPassphrase, privateKeyPassphrase, nullptr};
    ThreadKeys keys[ThreadCount];
    for (int i = 0; i < ThreadCount; i++)
    {
        keys[i].passphrase = "master passphrase of thread " + std::to_string(i);
        REQUIRE(ReencryptPrivateKey(privateKeys[i % 3], privateKeyPassphrases[i % 3], keys[i].passphrase,
                                    keys[i].privatePem, keys[i].publicPem));
        REQUIRE(RAND_bytes(keys[i].symmetricKey, SYMMETRIC_KEY_SIZE) == 1);
    }

    std::atomic<bool> start(false);
    ThreadOutcome outcomes[ThreadCount];
    std::vector<std::thread> threads;
    for (int i = 0; i < ThreadCount; i++)
    {
        threads.emplace_back(Worker, i, std::cref(keys[i]), std::ref(start), std::ref(outcomes[i]));
    }
    start = true;
    for (std::thread &thread : threads)
    {
        thread.join();
    }

    int noKeyring = 0;
    for (int i = 0; i < ThreadCount; i++)
    {
        if (outcomes[i].result == ThreadResult::NoKeyring)
        {
            noKeyring++;
        }
        else if (outcomes[i].result == ThreadResult::Failed)
        {
            std::cerr << "    thread " << i << " failed: " << outcomes[i].failure << "\n";
        }
        CHECK(outcomes[i].result != ThreadResult::Failed);
    }

    if (noKeyring > 0)
    {
        SKIP_WITHOUT_KEYRING("kernel thread keyring not available");
    }
}
