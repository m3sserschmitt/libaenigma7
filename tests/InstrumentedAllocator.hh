// SPDX-License-Identifier: MIT
// Copyright (c) 2022-2026 Romulus-Emanuel Ruja <romulus.ruja@aenigma.ro>

#ifndef INSTRUMENTED_ALLOCATOR_HH
#define INSTRUMENTED_ALLOCATOR_HH

// The aenigma_alloc_test executable replaces the global C++ allocation functions (see
// InstrumentedAllocator.cc). Through symbol interposition this also covers every new/delete in
// libaenigma, so tests can observe and steer the library's allocations:
//   - fail a chosen allocation (std::bad_alloc), to test allocation-failure handling;
//   - scan every block released with delete for a byte pattern, to test that secrets are wiped
//     before their memory is freed.
// OpenSSL allocates with malloc, so its internal allocations are not affected.

#include <cstddef>

namespace instrumented_allocator
{
    // Fail the allocation after `allocations` more successful ones (0: the next one); fails a single
    // allocation, later ones succeed. Pass -1 to stop failing.
    void FailAllocationAfter(long allocations);

    // Whether the requested failure has happened since the last FailAllocationAfter call.
    bool FailureInjected();

    // Start counting freed blocks that still contain `pattern` (at most 64 bytes).
    void StartScanningFreedMemory(const unsigned char *pattern, size_t patternLen);

    // Stop scanning; returns how many freed blocks contained the pattern.
    size_t StopScanningFreedMemory();
}

#endif
