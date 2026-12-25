// SPDX-License-Identifier: MIT
// Copyright (c) 2022-2026 Romulus-Emanuel Ruja <romulus.ruja@aenigma.ro>

#include "InstrumentedAllocator.hh"

#include <cstdlib>
#include <cstring>
#include <malloc.h>
#include <new>

namespace
{
    long allocationsBeforeFailure = -1; // -1: never fail
    bool failureInjected = false;

    const size_t MaxPatternLen = 64;
    bool scanning = false;
    unsigned char pattern[MaxPatternLen];
    size_t patternLen = 0;
    size_t blocksContainingPattern = 0;

    void *Allocate(size_t size)
    {
        if (allocationsBeforeFailure == 0)
        {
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

    void Release(void *memory)
    {
        // must not allocate: runs inside operator delete
        if (scanning and memory and memmem(memory, malloc_usable_size(memory), pattern, patternLen))
        {
            blocksContainingPattern++;
        }
        free(memory);
    }
}

namespace instrumented_allocator
{
    void FailAllocationAfter(long allocations)
    {
        allocationsBeforeFailure = allocations;
        failureInjected = false;
    }

    bool FailureInjected() { return failureInjected; }

    void StartScanningFreedMemory(const unsigned char *data, size_t len)
    {
        patternLen = len < MaxPatternLen ? len : MaxPatternLen;
        memcpy(pattern, data, patternLen);
        blocksContainingPattern = 0;
        scanning = patternLen > 0;
    }

    size_t StopScanningFreedMemory()
    {
        scanning = false;
        return blocksContainingPattern;
    }
}

void *operator new(size_t size) { return AllocateOrThrow(size); }
void *operator new[](size_t size) { return AllocateOrThrow(size); }
void *operator new(size_t size, const std::nothrow_t &) noexcept { return Allocate(size); }
void *operator new[](size_t size, const std::nothrow_t &) noexcept { return Allocate(size); }
void operator delete(void *memory) noexcept { Release(memory); }
void operator delete[](void *memory) noexcept { Release(memory); }
void operator delete(void *memory, size_t) noexcept { Release(memory); }
void operator delete[](void *memory, size_t) noexcept { Release(memory); }
void operator delete(void *memory, const std::nothrow_t &) noexcept { Release(memory); }
void operator delete[](void *memory, const std::nothrow_t &) noexcept { Release(memory); }
