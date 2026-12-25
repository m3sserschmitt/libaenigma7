// SPDX-License-Identifier: MIT
// Copyright (c) 2022-2026 Romulus-Emanuel Ruja <romulus.ruja@aenigma.ro>

#include "FailingOpenSslContexts.hh"

#include <dlfcn.h>
#include <openssl/evp.h>

namespace
{
    bool failContextAllocations = false;

    template <typename Function>
    Function NextDefinition(const char *name)
    {
        return reinterpret_cast<Function>(dlsym(RTLD_NEXT, name));
    }
}

void failing_openssl_contexts::FailContextAllocations(bool fail)
{
    failContextAllocations = fail;
}

extern "C" EVP_CIPHER_CTX *EVP_CIPHER_CTX_new(void)
{
    static auto real = NextDefinition<EVP_CIPHER_CTX *(*)(void)>("EVP_CIPHER_CTX_new");
    return failContextAllocations ? nullptr : real();
}

extern "C" EVP_MD_CTX *EVP_MD_CTX_new(void)
{
    static auto real = NextDefinition<EVP_MD_CTX *(*)(void)>("EVP_MD_CTX_new");
    return failContextAllocations ? nullptr : real();
}
