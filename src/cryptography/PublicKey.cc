// SPDX-License-Identifier: MIT
// Copyright (c) 2022-2026 Romulus-Emanuel Ruja <romulus.ruja@aenigma.ro>

#include "cryptography/PublicKey.hh"

#include <cstring>
#include <openssl/bio.h>
#include <openssl/pem.h>

// public keys are never encrypted: refuse any passphrase request (e.g. when an encrypted
// private key is passed by mistake) rather than letting OpenSSL prompt on the terminal
void PublicKey::setKeyFromBio(void *bio, char *)
{
    this->setKey(PEM_read_bio_PUBKEY((BIO *)bio, nullptr, NoPassphraseCallback, nullptr));
}

void PublicKey::setKeyFromFile(FILE *file, char *)
{
    this->setKey(PEM_read_PUBKEY(file, nullptr, NoPassphraseCallback, nullptr));
}
