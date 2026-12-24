// SPDX-License-Identifier: MIT
// Copyright (c) 2022-2026 Romulus-Emanuel Ruja <romulus.ruja@aenigma.ro>

#include "TestFramework.hh"
#include "TestUtils.hh"
#include "TestData.hh"

#include <cstring>

#include "FailingOpenSslContexts.hh"
#include "InstrumentedAllocator.hh"

// Fault injection: each test fails the 1st, 2nd, 3rd, ... C++ allocation of one API operation in
// turn (see InstrumentedAllocator.hh) and checks that:
//   - no exception escapes the C API (std::bad_alloc through extern "C" is undefined behaviour),
//   - the operation reports its documented failure value instead of a partial result,
//   - nothing leaks (LeakSanitizer, in the LIBAENIGMA_ENABLE_SANITIZERS build),
//   - the context keeps working once allocations succeed again.
// OpenSSL allocates with malloc and reports failures through return codes, so it is not affected.

using namespace instrumented_allocator;

enum class Outcome
{
    Succeeded,     // full, correct result
    FailedCleanly, // documented failure value (nullptr / -1 / false)
    Inconsistent   // anything else, e.g. a result with a wrong length
};

static const long MaxAllocationsPerOperation = 10000;

// The operation runs while allocations may fail, so it must only call the library and compare
// results (no test-framework calls, which may allocate); it returns what it observed.
template <typename Operation>
static void ForEachAllocationFailure(Operation operation)
{
    for (long failAt = 0; failAt < MaxAllocationsPerOperation; failAt++)
    {
        FailAllocationAfter(failAt);

        bool escaped = false;
        Outcome outcome = Outcome::Inconsistent;
        try
        {
            outcome = operation();
        }
        catch (...)
        {
            escaped = true;
        }

        bool failureInjected = FailureInjected();
        FailAllocationAfter(-1);

        if (escaped or outcome == Outcome::Inconsistent or (failureInjected and outcome != Outcome::FailedCleanly))
        {
            std::cerr << "    failing allocation #" << failAt << ": "
                      << (escaped ? "exception escaped the C API" : "unexpected result") << "\n";
            CHECK(!escaped);
            CHECK(outcome != Outcome::Inconsistent);
            CHECK(!failureInjected or outcome == Outcome::FailedCleanly);
            return;
        }

        if (!failureInjected)
        {
            // the operation completed without reaching the failing allocation: all paths covered
            CHECK(outcome == Outcome::Succeeded);
            return;
        }
    }

    CHECK(!"operation never completed within MaxAllocationsPerOperation allocations");
}

static Outcome ContextOutcome(CryptoContext *ctx)
{
    Outcome outcome = ctx ? Outcome::Succeeded : Outcome::FailedCleanly;
    FreeContext(ctx);
    return outcome;
}

static Outcome RunOutcome(const unsigned char *out, int outLen, const unsigned char *expected, int expectedLen)
{
    if (!out)
    {
        return outLen == -1 ? Outcome::FailedCleanly : Outcome::Inconsistent;
    }
    if (outLen != expectedLen)
    {
        return Outcome::Inconsistent;
    }
    return !expected || memcmp(out, expected, expectedLen) == 0 ? Outcome::Succeeded : Outcome::Inconsistent;
}

TEST_CASE(AllocationFailureCreatingContexts)
{
    ForEachAllocationFailure([] { return ContextOutcome(CreateSymmetricEncryptionContext(symmetricKey)); });
    ForEachAllocationFailure([] { return ContextOutcome(CreateSymmetricDecryptionContext(symmetricKey)); });
    ForEachAllocationFailure([] { return ContextOutcome(CreateAsymmetricEncryptionContext(publicKey)); });
    ForEachAllocationFailure([] { return ContextOutcome(CreateAsymmetricDecryptionContext(privateKey, privateKeyPassphrase)); });
    ForEachAllocationFailure([] { return ContextOutcome(CreateSignatureContext(privateKey, privateKeyPassphrase)); });
    ForEachAllocationFailure([] { return ContextOutcome(CreateVerificationContext(publicKey)); });
    ForEachAllocationFailure([] { return ContextOutcome(CreateAsymmetricDecryptionContextFromFile(privateKeyFile, privateKeyPassphrase)); });
    ForEachAllocationFailure([] { return ContextOutcome(CreateSignatureContextFromFile(privateKeyFile, privateKeyPassphrase)); });
}

TEST_CASE(AllocationFailureInSymmetricOperations)
{
    ContextPtr enc(CreateSymmetricEncryptionContext(symmetricKey));
    ContextPtr dec(CreateSymmetricDecryptionContext(symmetricKey));
    REQUIRE(enc);
    REQUIRE(dec);

    ForEachAllocationFailure([&] {
        int outLen = 0;
        const unsigned char *out = Run(enc.get(), plaintext, plaintextLen, outLen);
        return RunOutcome(out, outLen, nullptr, symmetricCipherLen);
    });

    ForEachAllocationFailure([&] {
        int outLen = 0;
        const unsigned char *out = Run(dec.get(), symmetricCiphertext, symmetricCipherLen, outLen);
        return RunOutcome(out, outLen, plaintext, plaintextLen);
    });
}

TEST_CASE(AllocationFailureInAsymmetricOperations)
{
    ContextPtr enc(CreateAsymmetricEncryptionContext(publicKey));
    ContextPtr dec(CreateAsymmetricDecryptionContext(privateKey, privateKeyPassphrase));
    REQUIRE(enc);
    REQUIRE(dec);

    ForEachAllocationFailure([&] {
        int outLen = 0;
        const unsigned char *out = Run(enc.get(), plaintext, plaintextLen, outLen);
        return RunOutcome(out, outLen, nullptr, asymmetricCipherLen);
    });

    ForEachAllocationFailure([&] {
        int outLen = 0;
        const unsigned char *out = Run(dec.get(), asymmetricCiphertext, asymmetricCipherLen, outLen);
        return RunOutcome(out, outLen, plaintext, plaintextLen);
    });
}

TEST_CASE(AllocationFailureInSignatureOperations)
{
    ContextPtr sign(CreateSignatureContext(privateKey, privateKeyPassphrase));
    ContextPtr verify(CreateVerificationContext(publicKey));
    REQUIRE(sign);
    REQUIRE(verify);

    ForEachAllocationFailure([&] {
        int outLen = 0;
        const unsigned char *out = Run(sign.get(), plaintext, plaintextLen, outLen);
        return RunOutcome(out, outLen, signedData, signedDatalen);
    });

    ForEachAllocationFailure([&] {
        return RunVerification(verify.get(), signedData, signedDatalen) ? Outcome::Succeeded : Outcome::FailedCleanly;
    });
}

TEST_CASE(AllocationFailureInOnionOperations)
{
    ForEachAllocationFailure([] {
        const char *keys[] = {publicKey, publicKey2};
        const char *addresses[] = {address, address};
        int onionLength = 0;
        const unsigned char *sealed = SealOnion(plaintext, plaintextLen, keys, addresses, 2, onionLength);
        Outcome outcome = RunOutcome(sealed, onionLength, nullptr, 652);
        FreeOnion(sealed);
        return outcome;
    });

    ContextPtr ctx(CreateAsymmetricDecryptionContext(privateKey, privateKeyPassphrase));
    REQUIRE(ctx);

    ForEachAllocationFailure([&] {
        int len = 0;
        const unsigned char *opened = UnsealOnionEx(ctx.get(), onion, onionLen, len);
        Outcome outcome = RunOutcome(opened, len, nullptr, ADDRESS_SIZE + plaintextLen);
        if (outcome == Outcome::Succeeded and memcmp(opened + ADDRESS_SIZE, plaintext, plaintextLen) != 0)
        {
            outcome = Outcome::Inconsistent;
        }
        return outcome;
    });
}

TEST_CASE(AllocationFailureInSizeHelpers)
{
    ForEachAllocationFailure([] {
        int size = GetPKeySize(publicKey);
        return size == 256 ? Outcome::Succeeded : size == -1 ? Outcome::FailedCleanly : Outcome::Inconsistent;
    });
}

TEST_CASE(AllocationFailureReadingMasterPassphrase)
{
    REQUIRE(SetMasterPassphraseName("AenigmaTestMasterPassphrase"));
    if (CreateMasterPassphrase(privateKeyPassphrase) < 0)
    {
        SKIP_WITHOUT_KEYRING("kernel thread keyring not available");
    }

    // the passphrase is read from the kernel keyring inside an OpenSSL callback
    ForEachAllocationFailure([] { return ContextOutcome(CreateAsymmetricDecryptionContext(privateKey)); });

    RemoveMasterPassphrase();
}

// OpenSSL reports an out-of-memory context allocation by returning nullptr; every operation must
// fail cleanly instead of handing that nullptr to OpenSSL, and work again once allocation succeeds.
TEST_CASE(OpenSslContextAllocationFailure)
{
    ContextPtr symmetricEnc(CreateSymmetricEncryptionContext(symmetricKey));
    ContextPtr symmetricDec(CreateSymmetricDecryptionContext(symmetricKey));
    ContextPtr asymmetricEnc(CreateAsymmetricEncryptionContext(publicKey));
    ContextPtr asymmetricDec(CreateAsymmetricDecryptionContext(privateKey, privateKeyPassphrase));
    ContextPtr sign(CreateSignatureContext(privateKey, privateKeyPassphrase));
    ContextPtr verify(CreateVerificationContext(publicKey));
    REQUIRE(symmetricEnc);
    REQUIRE(symmetricDec);
    REQUIRE(asymmetricEnc);
    REQUIRE(asymmetricDec);
    REQUIRE(sign);
    REQUIRE(verify);

    struct Operation
    {
        CryptoContext *ctx;
        const unsigned char *in;
        unsigned int inLen;
    };
    const Operation operations[] = {
        {symmetricEnc.get(), plaintext, plaintextLen},
        {symmetricDec.get(), symmetricCiphertext, symmetricCipherLen},
        {asymmetricEnc.get(), plaintext, plaintextLen},
        {asymmetricDec.get(), asymmetricCiphertext, asymmetricCipherLen},
        {sign.get(), plaintext, plaintextLen},
    };

    for (const Operation &operation : operations)
    {
        int outLen = 0;
        failing_openssl_contexts::FailContextAllocations(true);
        const unsigned char *out = Run(operation.ctx, operation.in, operation.inLen, outLen);
        failing_openssl_contexts::FailContextAllocations(false);
        CHECK(out == nullptr);
        CHECK(outLen == -1);

        CHECK(Run(operation.ctx, operation.in, operation.inLen, outLen) != nullptr);
        CHECK(outLen > 0);
    }

    failing_openssl_contexts::FailContextAllocations(true);
    bool verified = RunVerification(verify.get(), signedData, signedDatalen);
    failing_openssl_contexts::FailContextAllocations(false);
    CHECK(!verified);
    CHECK(RunVerification(verify.get(), signedData, signedDatalen));
}
