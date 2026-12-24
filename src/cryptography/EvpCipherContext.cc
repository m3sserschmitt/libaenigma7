// SPDX-License-Identifier: MIT
// Copyright (c) 2022-2026 Romulus-Emanuel Ruja <romulus.ruja@aenigma.ro>


#include "cryptography/EvpCipherContext.hh"

#include <openssl/evp.h>
#include <openssl/rand.h>

void EvpCipherContext::freeCipherContext()
{
    EVP_CIPHER_CTX_free((EVP_CIPHER_CTX *)this->getCipherContext());
    this->cipherContext = nullptr;
}

bool EvpCipherContext::allocateCipherContext()
{
    this->freeCipherContext();
    this->cipherContext = EVP_CIPHER_CTX_new();

    return this->cipherContext != nullptr;
}

bool EvpCipherContext::generateIV()
{
    auto *randomData = new unsigned char[IV_SIZE + 1];
    if(RAND_bytes(randomData, IV_SIZE) != 1)
    {
        SecureWipe(randomData, IV_SIZE);
        delete[] randomData;
        return false;
    }
    
    bool ok = this->writeIV(randomData);

    SecureWipe(randomData, IV_SIZE);
    delete[] randomData;

    return ok;
}
