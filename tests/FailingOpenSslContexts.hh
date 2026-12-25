// SPDX-License-Identifier: MIT
// Copyright (c) 2022-2026 Romulus-Emanuel Ruja <romulus.ruja@aenigma.ro>

#ifndef FAILING_OPENSSL_CONTEXTS_HH
#define FAILING_OPENSSL_CONTEXTS_HH

// The aenigma_alloc_test executable defines EVP_CIPHER_CTX_new and EVP_MD_CTX_new (see
// FailingOpenSslContexts.cc). Through symbol interposition libaenigma calls these instead of
// OpenSSL's, so a test can make them return nullptr, as OpenSSL does when it runs out of memory.

namespace failing_openssl_contexts
{
    // While enabled, EVP_CIPHER_CTX_new and EVP_MD_CTX_new return nullptr.
    void FailContextAllocations(bool fail);
}

#endif
