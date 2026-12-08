#include "TestFramework.hh"
#include "TestUtils.hh"
#include "TestData.hh"

#include <cstdlib>
#include <cstring>
#include <new>

// Fault injection for C++ allocations: this executable replaces the global allocation functions,
// which also replaces them for libaenigma (symbol interposition). Each test fails the 1st, 2nd,
// 3rd, ... allocation of one API operation in turn and checks that:
//   - no exception escapes the C API (std::bad_alloc through extern "C" is undefined behaviour),
//   - the operation reports its documented failure value instead of a partial result,
//   - nothing leaks (LeakSanitizer, in the AENIGMA_ENABLE_SANITIZERS build),
//   - the context keeps working once allocations succeed again.
// OpenSSL allocates with malloc and reports failures through return codes, so it is not affected.
//
// Kept in its own executable so the replaced allocator never affects the main test suite.

namespace
{
    long allocationsBeforeFailure = -1; // -1: never fail
    bool failureInjected = false;

    void *Allocate(size_t size)
    {
        if (allocationsBeforeFailure == 0)
        {
            // fail exactly one allocation; later ones (e.g. on cleanup paths) succeed
            allocationsBeforeFailure = -1;
            failureInjected = true;
            return nullptr;
        }

        if (allocationsBeforeFailure > 0)
        {
            allocationsBeforeFailure--;
        }

        return malloc(size ? size : 1);
    }

    void *AllocateOrThrow(size_t size)
    {
        void *memory = Allocate(size);
        if (!memory)
        {
            throw std::bad_alloc();
        }
        return memory;
    }
}

void *operator new(size_t size) { return AllocateOrThrow(size); }
void *operator new[](size_t size) { return AllocateOrThrow(size); }
void *operator new(size_t size, const std::nothrow_t &) noexcept { return Allocate(size); }
void *operator new[](size_t size, const std::nothrow_t &) noexcept { return Allocate(size); }
void operator delete(void *memory) noexcept { free(memory); }
void operator delete[](void *memory) noexcept { free(memory); }
void operator delete(void *memory, size_t) noexcept { free(memory); }
void operator delete[](void *memory, size_t) noexcept { free(memory); }
void operator delete(void *memory, const std::nothrow_t &) noexcept { free(memory); }
void operator delete[](void *memory, const std::nothrow_t &) noexcept { free(memory); }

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
        allocationsBeforeFailure = failAt;
        failureInjected = false;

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

        allocationsBeforeFailure = -1;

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
        delete[] sealed;
        return outcome;
    });

    ContextPtr ctx(CreateAsymmetricDecryptionContext(privateKey, privateKeyPassphrase));
    REQUIRE(ctx);

    ForEachAllocationFailure([&] {
        int len = 0;
        const unsigned char *opened = UnsealOnion(ctx.get(), onion, len);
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
        SKIP("kernel thread keyring not available");
    }

    // the passphrase is read from the kernel keyring inside an OpenSSL callback
    ForEachAllocationFailure([] { return ContextOutcome(CreateAsymmetricDecryptionContext(privateKey)); });

    RemoveMasterPassphrase();
}
