#ifndef I_CRYPTO_CONTEXT_BUILDER_HH
#define I_CRYPTO_CONTEXT_BUILDER_HH

#include "cryptography/CryptoContext.hh"

class ICryptoContextBuilder
{
public:
    virtual ~ICryptoContextBuilder() {}
    virtual CryptoContext *build() = 0;
};

#endif
