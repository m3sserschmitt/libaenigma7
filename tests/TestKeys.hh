// SPDX-License-Identifier: MIT
// Copyright (c) 2022-2026 Romulus-Emanuel Ruja <romulus.ruja@aenigma.ro>

#ifndef TEST_KEYS_HH
#define TEST_KEYS_HH

// RSA keys for tests that need keys of their own (e.g. one per thread, or a passphrase that none of
// the fixtures in TestData.hh uses). Needs OpenSSL linked into the test executable.

#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <string>

namespace test_keys_detail
{
    inline std::string BioToString(BIO *bio)
    {
        char *data = nullptr;
        long len = BIO_get_mem_data(bio, &data);
        return std::string(data, len);
    }

    // PEM encodes pkey: the private key encrypted with passphrase, plus its public key
    inline bool WriteEncryptedKeyPair(EVP_PKEY *pkey, const std::string &passphrase, std::string &privatePem, std::string &publicPem)
    {
        BIO *privateBio = BIO_new(BIO_s_mem());
        BIO *publicBio = BIO_new(BIO_s_mem());
        bool ok = privateBio && publicBio &&
                  PEM_write_bio_PrivateKey(privateBio, pkey, EVP_aes_256_cbc(),
                                           (const unsigned char *)passphrase.data(), (int)passphrase.size(), nullptr, nullptr) == 1 &&
                  PEM_write_bio_PUBKEY(publicBio, pkey) == 1;
        if (ok)
        {
            privatePem = BioToString(privateBio);
            publicPem = BioToString(publicBio);
        }

        BIO_free(privateBio);
        BIO_free(publicBio);
        return ok;
    }
}

// PEM encodes a freshly generated key: the private one encrypted with passphrase, plus its public
// one. RSA key generation is slow (up to seconds): prefer ReencryptPrivateKey where a known key will do.
inline bool GenerateEncryptedKeyPair(const std::string &passphrase, std::string &privatePem, std::string &publicPem)
{
    EVP_PKEY *pkey = EVP_RSA_gen(2048);
    if (!pkey)
    {
        return false;
    }

    bool ok = test_keys_detail::WriteEncryptedKeyPair(pkey, passphrase, privatePem, publicPem);
    EVP_PKEY_free(pkey);
    return ok;
}

// Re-encodes an existing PEM private key (encrypted with oldPassphrase, or unencrypted) under
// newPassphrase; also returns its public key.
inline bool ReencryptPrivateKey(const char *pem, const char *oldPassphrase, const std::string &newPassphrase,
                                std::string &privatePem, std::string &publicPem)
{
    BIO *bio = BIO_new_mem_buf(pem, -1);
    EVP_PKEY *pkey = bio ? PEM_read_bio_PrivateKey(bio, nullptr, nullptr, (void *)oldPassphrase) : nullptr;
    BIO_free(bio);
    if (!pkey)
    {
        return false;
    }

    bool ok = test_keys_detail::WriteEncryptedKeyPair(pkey, newPassphrase, privatePem, publicPem);
    EVP_PKEY_free(pkey);
    return ok;
}

#endif
