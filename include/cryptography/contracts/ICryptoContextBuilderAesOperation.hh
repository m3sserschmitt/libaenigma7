// SPDX-License-Identifier: MIT
// Copyright (c) 2022-2026 Romulus-Emanuel Ruja <romulus.ruja@aenigma.ro>

#ifndef I_CRYPTO_CONTEXT_BUILDER_AES_OPERATION_HH
#define I_CRYPTO_CONTEXT_BUILDER_AES_OPERATION_HH

#include "ICryptoContextBuilderKeyData.hh"

class ICryptoContextBuilderAesOperation
{
public:
    virtual ~ICryptoContextBuilderAesOperation() {}
    virtual ICryptoContextBuilderKeyData *useEncryption() = 0;
    virtual ICryptoContextBuilderKeyData *useDecryption() = 0;
};

#endif
