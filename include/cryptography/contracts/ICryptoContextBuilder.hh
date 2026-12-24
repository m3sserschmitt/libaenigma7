// SPDX-License-Identifier: MIT
// Copyright (c) 2022-2026 Romulus-Emanuel Ruja <romulus.ruja@aenigma.ro>

#ifndef I_CRYPTO_CONTEXT_BUILDER_HH
#define I_CRYPTO_CONTEXT_BUILDER_HH

#include "cryptography/CryptoContext.hh"

class ICryptoContextBuilder
{
public:
    virtual ~ICryptoContextBuilder() {}
    virtual CryptoContext *build() = 0;
};

#endif
