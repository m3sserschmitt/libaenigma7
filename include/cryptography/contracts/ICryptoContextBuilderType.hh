// SPDX-License-Identifier: MIT
// Copyright (c) 2022-2026 Romulus-Emanuel Ruja <romulus.ruja@aenigma.ro>

#ifndef I_CRYPTO_CONTEXT_BUILDER_TYPE_HH
#define I_CRYPTO_CONTEXT_BUILDER_TYPE_HH

#include "ICryptoContextBuilderRsaOperation.hh"
#include "ICryptoContextBuilderAesOperation.hh"

class ICryptoContextBuilderType
{
public:
    virtual ~ICryptoContextBuilderType() {}
    virtual ICryptoContextBuilderRsaOperation *useRsa() = 0;
    virtual ICryptoContextBuilderAesOperation *useAes() = 0;
};

#endif
