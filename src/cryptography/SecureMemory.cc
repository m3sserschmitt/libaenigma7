// SPDX-License-Identifier: MIT
// Copyright (c) 2022-2026 Romulus-Emanuel Ruja <romulus.ruja@aenigma.ro>

#include "cryptography/SecureMemory.hh"

#include <openssl/crypto.h>

void SecureWipe(void *data, size_t size)
{
    if (data and size > 0)
    {
        OPENSSL_cleanse(data, size);
    }
}
