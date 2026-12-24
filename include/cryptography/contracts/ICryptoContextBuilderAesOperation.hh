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
