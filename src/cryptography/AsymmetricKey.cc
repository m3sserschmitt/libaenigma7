// SPDX-License-Identifier: MIT
// Copyright (c) 2022-2026 Romulus-Emanuel Ruja <romulus.ruja@aenigma.ro>

#include "cryptography/AsymmetricKey.hh"
#include "cryptography/SecureMemory.hh"

#include <cstring>
#include <openssl/bio.h>
#include <openssl/pem.h>

char *AsymmetricKey::AllocatePassphraseBuffer(const char *passphrase, int &outSize)
{
    outSize = 0;
    if (not passphrase)
    {
        return nullptr;
    }

    outSize = (int)strlen(passphrase);
    char *newBuffer = new char[outSize + 1];
    memcpy(newBuffer, passphrase, outSize + 1); // the length is known: copy the terminator with it

    return newBuffer;
}

int AsymmetricKey::NoPassphraseCallback(char *, int, int, void *)
{
    return -1;
}

void AsymmetricKey::FreePassphraseBuffer(char *passphrase, int size)
{
    if (passphrase)
    {
        SecureWipe(passphrase, size);
        delete[] passphrase;
    }
}

bool AsymmetricKey::setKeyData(const unsigned char *keyData, unsigned int len, const char *passphrase)
{
    this->freeKey();

    // allocate the passphrase copy first: it may throw, and nothing must be open by then
    int pLen;
    char *p = AllocatePassphraseBuffer(passphrase, pLen);

    BIO *bio = BIO_new_mem_buf((const char *)keyData, (int)len);

    if (bio)
    {
        this->setKeyFromBio(bio, p);
        BIO_free(bio);
    }

    FreePassphraseBuffer(p, pLen);

    return this->notNullKeyData();
}

bool AsymmetricKey::readKeyFile(const char *path, const char *passphrase)
{
    this->freeKey();

    // allocate the passphrase copy first: it may throw, and nothing must be open by then
    int pLen;
    char *p = AllocatePassphraseBuffer(passphrase, pLen);

    FILE *keyFile = fopen(path, "r");

    if (keyFile)
    {
        this->setKeyFromFile(keyFile, p);
        fclose(keyFile);
    }

    FreePassphraseBuffer(p, pLen);

    return this->notNullKeyData();
}

void AsymmetricKey::freeKey()
{
    EVP_PKEY_free((EVP_PKEY *)this->getKeyData());
    this->setKey(nullptr);
}

int AsymmetricKey::getSize() const
{
    return this->notNullKeyData() ? EVP_PKEY_size((EVP_PKEY *)this->getKeyData()) : -1;
}
