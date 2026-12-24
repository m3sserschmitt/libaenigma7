#ifndef I_CRYPTO_CONTEXT_BUILDER_TYPE_HH
#define I_CRYPTO_CONTEXT_BUILDER_TYPE_HH

#include "ICryptoContextBuilderRsaOperation.hh"
#include "ICryptoContextBuilderAesOperation.hh"

class ICryptoContextBuilderType
{
public:
    virtual ~ICryptoContextBuilderType() {}
    virtual ICryptoContextBuilderRsaOperation *useRsa() = 0;
    virtual ICryptoContextBuilderAesOperation *useAes() = 0;
};

#endif
