// SPDX-License-Identifier: MIT
// Copyright (c) 2022-2026 Romulus-Emanuel Ruja <romulus.ruja@aenigma.ro>

#ifndef SYMMETRIC_KEY_HH
#define SYMMETRIC_KEY_HH

#include "Key.hh"
#include "Constants.hh"
#include "SecureMemory.hh"
#include <cstring>

class SymmetricKey : public Key
{
private:
    unsigned char *key;

    bool writeKeyData(const unsigned char *keyData)
    {
        if (keyData and this->key)
        {
            memcpy(this->key, keyData, SYMMETRIC_KEY_SIZE);
            return true;
        }

        return false;
    }

    void zeroKeyData()
    {
        if (this->notNullKeyData())
        {
            SecureWipe(this->key, SYMMETRIC_KEY_SIZE);
        }
    }

    void cleanup() { this->freeKey(); }

public:
    SymmetricKey(const SymmetricKey &) = delete;

    const SymmetricKey &operator=(const SymmetricKey &) = delete;

    ~SymmetricKey() override { this->cleanup(); }

    SymmetricKey() : Key() { this->key = new unsigned char[SYMMETRIC_KEY_SIZE]; }

    explicit SymmetricKey(const unsigned char *keyData) : Key()
    {
        this->key = new unsigned char[SYMMETRIC_KEY_SIZE];
        this->writeKeyData(keyData);
    }

    // a symmetric key is exactly SYMMETRIC_KEY_SIZE raw bytes: any other length would be over-read
    // or silently cut, so it is rejected; there is no passphrase
    bool setKeyData(const unsigned char *keyData, unsigned int keyLen, const char *) override
    {
        return keyLen == SYMMETRIC_KEY_SIZE and this->writeKeyData(keyData);
    }

    bool readKeyFile(const char *, const char *) override { return false; }

    [[nodiscard]] const void *getKeyData() const override { return this->key; }

    [[nodiscard]] int getSize() const override { return this->notNullKeyData() ? SYMMETRIC_KEY_SIZE : -1; }

    void freeKey() override
    {
        this->zeroKeyData();
        delete[] this->key;
        this->key = nullptr;
    }
};

#endif
