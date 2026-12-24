// SPDX-License-Identifier: MIT
// Copyright (c) 2022-2026 Romulus-Emanuel Ruja <romulus.ruja@aenigma.ro>

#ifndef CRYPTO_CONTEXT_HH
#define CRYPTO_CONTEXT_HH

#include "CryptoMachine.hh"
#include "CryptoOperation.hh"
#include "Key.hh"

#include <climits>

class CryptoContext
{
private:
    Key *key;
    EvpContext *cipher;
    CryptoMachine *cryptoMachine;
    CryptoOperation operation;

    [[nodiscard]] bool notNullCryptoMachine() const { return this->cryptoMachine != nullptr; }

    void freeKey()
    {
        delete this->key;
        this->key = nullptr;
    }

    void freeCipher()
    {
        delete this->cipher;
        this->cipher = nullptr;
    }

    void freeCryptoMachine()
    {
        delete this->cryptoMachine;
        this->cryptoMachine = nullptr;
    }

public:
    ~CryptoContext() { this->cleanup(); }

    CryptoContext(Key *key, EvpContext *cipher, CryptoMachine *cryptoMachine, CryptoOperation operation)
    {
        this->cryptoMachine = cryptoMachine;
        this->key = key;
        this->cipher = cipher;
        this->operation = operation;
    }

    CryptoContext(const CryptoContext &) = delete;
    const CryptoContext &operator=(const CryptoContext &) = delete;

    CryptoContext()
    {
        this->cryptoMachine = nullptr;
        this->key = nullptr;
        this->cipher = nullptr;
        this->operation = CryptoOperation::None;
    }

    bool setInput(const unsigned char *data, unsigned int dataLen)
    {
        // EncrypterData allocates dataLen bytes even for null data, so a null pointer with a
        // non-zero length would be processed as uninitialised memory; null with 0 is empty input
        if (data == nullptr and dataLen > 0)
        {
            return false;
        }

        // OpenSSL takes int lengths: larger inputs would be truncated or turn negative
        if (dataLen > INT_MAX)
        {
            return false;
        }

        if (notNullCryptoMachine())
        {
            this->cryptoMachine->setInput(data, dataLen);
            return true;
        }
        return false;
    }

    [[nodiscard]] const EncrypterResult *getOutput() const
    {
        return this->notNullCryptoMachine() ? this->cryptoMachine->getOutput() : nullptr;
    }

    [[nodiscard]] CryptoOperation getOperation() const { return this->operation; }

    bool run() { return this->notNullCryptoMachine() and this->cryptoMachine->run(); }

    // reverse order of dependency: the machine uses the cipher, and the cipher uses the key, so
    // nothing is ever left pointing at a freed object while it is being destroyed
    void cleanup()
    {
        this->freeCryptoMachine();
        this->freeCipher();
        this->freeKey();
    }
};

#endif
