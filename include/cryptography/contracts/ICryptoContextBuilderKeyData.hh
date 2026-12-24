// SPDX-License-Identifier: MIT
// Copyright (c) 2022-2026 Romulus-Emanuel Ruja <romulus.ruja@aenigma.ro>

#ifndef I_CRYPTO_CONTEXT_BUILDER_KEY_DATA_HH
#define I_CRYPTO_CONTEXT_BUILDER_KEY_DATA_HH

#include "ICryptoContextBuilder.hh"

class ICryptoContextBuilderKeyData
{
public:
    virtual ~ICryptoContextBuilderKeyData() {}
    virtual ICryptoContextBuilder *setKey(const unsigned char *key) = 0;
    virtual ICryptoContextBuilder *setKey(const char *key) = 0;
    virtual ICryptoContextBuilder *setKey(const char *Key, const char *passphrase) = 0;
    virtual ICryptoContextBuilder *readKeyData(const char *path, const char *passphrase) = 0;
    virtual ICryptoContextBuilder *readKeyData(const char *path) = 0;
};

#endif
