// SPDX-License-Identifier: MIT
// Copyright (c) 2022-2026 Romulus-Emanuel Ruja <romulus.ruja@aenigma.ro>

#ifndef I_CRYPTO_CONTEXT_BUILDER_RSA_OPERATION_HH
#define I_CRYPTO_CONTEXT_BUILDER_RSA_OPERATION_HH

#include "ICryptoContextBuilderKeyData.hh"

class ICryptoContextBuilderRsaOperation
{
public:
    virtual ~ICryptoContextBuilderRsaOperation() {}
    virtual ICryptoContextBuilderKeyData *useSignature() = 0;
    virtual ICryptoContextBuilderKeyData *useSignatureVerification() = 0;
    virtual ICryptoContextBuilderKeyData *useSealing() = 0;
    virtual ICryptoContextBuilderKeyData *useUnsealing() = 0;
};

#endif
