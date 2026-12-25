// SPDX-License-Identifier: MIT
// Copyright (c) 2022-2026 Romulus-Emanuel Ruja <romulus.ruja@aenigma.ro>

#include "TestFramework.hh"
#include "TestUtils.hh"

#include <cstring>
#include <memory>
#include <string>

// only for the KEY_SPEC_THREAD_KEYRING constant; see KernelKeys.cc for the extern "C"
extern "C"
{
#include <keyutils.h>
}

// The kernel key functions of the public API, used directly (the master passphrase builds on them).
// Keys go to the thread keyring of the (forked, per-test) process, so they do not outlive the test.

static const char *const TestKeyName = "AenigmaTestKernelKey";

static int CreateTestKeyOrSkip(const std::string &material)
{
    int handle = CreateKernelKey(material.data(), (unsigned int)material.size(), TestKeyName, KEY_SPEC_THREAD_KEYRING);
    if (handle < 0)
    {
        SKIP_WITHOUT_KEYRING("kernel thread keyring not available");
    }
    return handle;
}

// a heap buffer of exactly len bytes, filled with a sentinel: under AddressSanitizer a write past it
// is reported, and an untouched buffer can be told apart from one that was written
static std::unique_ptr<char[]> SentinelBuffer(size_t len)
{
    std::unique_ptr<char[]> buffer(new char[len ? len : 1]);
    memset(buffer.get(), 0x5A, len ? len : 1);
    return buffer;
}

static bool Untouched(const char *buffer, size_t len)
{
    for (size_t i = 0; i < len; i++)
    {
        if (buffer[i] != 0x5A)
        {
            return false;
        }
    }
    return true;
}

TEST_CASE(ReadKernelKeyExReadsIntoExactBuffer)
{
    std::string material = "kernel key material";
    int handle = CreateTestKeyOrSkip(material);

    size_t capacity = material.size() + 1; // key plus terminator, nothing more
    auto buffer = SentinelBuffer(capacity);
    CHECK(ReadKernelKeyEx(handle, buffer.get(), (unsigned int)capacity) == (int)material.size());
    CHECK(std::string(buffer.get()) == material);

    CHECK(RemoveKernelKey(handle));
}

TEST_CASE(ReadKernelKeyExRejectsSmallBuffer)
{
    std::string material = "kernel key material";
    int handle = CreateTestKeyOrSkip(material);

    // too small, even by just the terminator: fails without writing anything
    for (size_t capacity : {material.size(), (size_t)1})
    {
        auto buffer = SentinelBuffer(capacity);
        CHECK(ReadKernelKeyEx(handle, buffer.get(), (unsigned int)capacity) == -1);
        CHECK(Untouched(buffer.get(), capacity));
    }

    CHECK(RemoveKernelKey(handle));
}

TEST_CASE(ReadKernelKeyExLargestKey)
{
    std::string material(GetKernelKeyMaxSize(), 'k');
    int handle = CreateTestKeyOrSkip(material);

    size_t capacity = material.size() + 1;
    auto buffer = SentinelBuffer(capacity);
    CHECK(ReadKernelKeyEx(handle, buffer.get(), (unsigned int)capacity) == (int)material.size());
    CHECK(std::string(buffer.get()) == material);

    CHECK(RemoveKernelKey(handle));
}

TEST_CASE(ReadKernelKeyExInvalidArguments)
{
    char buffer[8];
    CHECK(ReadKernelKeyEx(-1, buffer, sizeof(buffer)) == -1);

    std::string material = "kernel key material";
    int handle = CreateTestKeyOrSkip(material);
    CHECK(ReadKernelKeyEx(handle, nullptr, 64) == -1);
    CHECK(ReadKernelKeyEx(handle, buffer, 0) == -1);

    // a removed key can no longer be read
    CHECK(RemoveKernelKey(handle));
    char large[64];
    CHECK(ReadKernelKeyEx(handle, large, sizeof(large)) == -1);
}

TEST_CASE(ReadKernelKeyWithoutCapacityStillWorks)
{
    std::string material = "kernel key material";
    int handle = CreateTestKeyOrSkip(material);

    // ReadKernelKey assumes a buffer of GetKernelKeyMaxSize() + 1 bytes
    auto buffer = SentinelBuffer(GetKernelKeyMaxSize() + 1);
    CHECK(ReadKernelKey(handle, buffer.get()) == (int)material.size());
    CHECK(std::string(buffer.get()) == material);
    CHECK(ReadKernelKey(-1, buffer.get()) == -1);
    CHECK(ReadKernelKey(handle, nullptr) == -1);

    CHECK(RemoveKernelKey(handle));
}
