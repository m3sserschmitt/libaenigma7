#include "cryptography/SecureMemory.hh"

#include <openssl/crypto.h>

void SecureWipe(void *data, size_t size)
{
    if (data and size > 0)
    {
        OPENSSL_cleanse(data, size);
    }
}
