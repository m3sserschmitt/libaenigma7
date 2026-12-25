// SPDX-License-Identifier: MIT
// Copyright (c) 2022-2026 Romulus-Emanuel Ruja <romulus.ruja@aenigma.ro>

#ifndef CRYPTO_CONTEXT_BUILDER_HH
#define CRYPTO_CONTEXT_BUILDER_HH

#include <exception>
#include <memory>

#include "contracts/ICryptoContextBuilderType.hh"
#include "CryptoContext.hh"
#include "PublicKey.hh"
#include "PrivateKey.hh"
#include "SymmetricKey.hh"
#include "SymmetricEvpCipherContext.hh"
#include "EncryptionMachine.hh"
#include "DecryptionMachine.hh"
#include "AsymmetricEvpCipherContext.hh"
#include "EvpMdContext.hh"

class CryptoContextBuilder
{
private:
    class Impl
        : public ICryptoContextBuilderType,
          public ICryptoContextBuilderRsaOperation,
          public ICryptoContextBuilderAesOperation,
          public ICryptoContextBuilderKeyData,
          public ICryptoContextBuilder
    {
    private:
        bool error;
        Key *key;
        CryptoContext *ctx;

    public:
        Impl()
        {
            this->ctx = nullptr;
            this->key = nullptr;
            error = false;
        }

        ~Impl() override
        {
            delete this->ctx;
            this->ctx = nullptr;
        }

        // Creates key, cipher and machine and hands them to a new CryptoContext. Each part is owned
        // by a unique_ptr until the context takes it over, so an allocation failure leaks nothing.
        template <typename KeyType, typename CipherType, typename MachineType>
        void assemble(CryptoOperation operation)
        {
            std::unique_ptr<Key> newKey(new KeyType());
            std::unique_ptr<EvpContext> cipher(new CipherType(newKey.get()));
            std::unique_ptr<CryptoMachine> machine(new MachineType(cipher.get()));

            this->ctx = new CryptoContext(newKey.get(), cipher.get(), machine.get(), operation);

            this->key = newKey.release();
            cipher.release();
            machine.release();
        }

        // a failed step marks the whole build as failed; it is never cleared until the next useRsa/useAes
        void requireSuccess(bool success)
        {
            if (not success)
            {
                this->error = true;
            }
        }

        ICryptoContextBuilder *setKey(const unsigned char *keyData) override
        {
            this->requireSuccess(this->key and keyData and this->key->setKeyData(keyData, SYMMETRIC_KEY_SIZE, nullptr));
            return this;
        }

        ICryptoContextBuilder *setKey(const char *keyData) override
        {
            return this->setKey(keyData, nullptr);
        }

        ICryptoContextBuilder *setKey(const char *keyData, const char *passphrase) override
        {
            this->requireSuccess(this->key and keyData and this->key->setKeyData((const unsigned char *)keyData, strlen(keyData), passphrase));
            return this;
        }

        ICryptoContextBuilder *readKeyData(const char *path, const char *passphrase) override
        {
            this->requireSuccess(this->key and path and this->key->readKeyFile(path, passphrase));
            return this;
        }

        ICryptoContextBuilder *readKeyData(const char *path) override
        {
            return this->readKeyData(path, nullptr);
        }

        ICryptoContextBuilderRsaOperation *useRsa() override
        {
            this->key = nullptr;
            this->ctx = nullptr;
            error = false;
            return this;
        }

        ICryptoContextBuilderAesOperation *useAes() override
        {
            this->key = nullptr;
            this->ctx = nullptr;
            error = false;
            return this;
        }

        ICryptoContextBuilderKeyData *useEncryption() override
        {
            if(error)
            {
                return this;
            }
            this->assemble<SymmetricKey, SymmetricEvpCipherContext, EncryptionMachine>(CryptoOperation::SymmetricEncryption);
            return this;
        }

        ICryptoContextBuilderKeyData *useDecryption() override
        {
            if(error)
            {
                return this;
            }
            this->assemble<SymmetricKey, SymmetricEvpCipherContext, DecryptionMachine>(CryptoOperation::SymmetricDecryption);
            return this;
        }

        ICryptoContextBuilderKeyData *useSignature() override
        {
            if(error)
            {
                return this;
            }
            this->assemble<PrivateKey, EvpMdContext, EncryptionMachine>(CryptoOperation::Signature);
            return this;
        }

        ICryptoContextBuilderKeyData *useSignatureVerification() override
        {
            if(error)
            {
                return this;
            }
            this->assemble<PublicKey, EvpMdContext, DecryptionMachine>(CryptoOperation::Verification);
            return this;
        }

        ICryptoContextBuilderKeyData *useSealing() override
        {
            if(error)
            {
                return this;
            }
            this->assemble<PublicKey, AsymmetricEvpCipherContext, EncryptionMachine>(CryptoOperation::Sealing);
            return this;
        }

        ICryptoContextBuilderKeyData *useUnsealing() override
        {
            if(error)
            {
                return this;
            }
            this->assemble<PrivateKey, AsymmetricEvpCipherContext, DecryptionMachine>(CryptoOperation::Unsealing);
            return this;
        }

        CryptoContext *build() override
        {
            CryptoContext *tempCtx = this->ctx;
            this->ctx = nullptr;

            if (error)
            {
                delete tempCtx;
                return nullptr;
            }

            return tempCtx;
        }
    };
public:
    CryptoContextBuilder(const CryptoContextBuilder &) = delete;
    const CryptoContextBuilder &operator=(const CryptoContextBuilder &) = delete;

    static ICryptoContextBuilderType *Create() { return new Impl(); }
};

#endif
