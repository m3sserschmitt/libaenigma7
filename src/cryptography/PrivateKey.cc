#include "cryptography/PrivateKey.hh"
#include "cryptography/Constants.hh"
#include "cryptography/Aenigma.hh"
#include "cryptography/KernelKeys.hh"
#include "cryptography/SecureMemory.hh"

#include <cstring>
#include <openssl/bio.h>
#include <openssl/pem.h>

#ifndef __ANDROID__
// see KernelKeys.cc: older keyutils headers lack __cplusplus guards
extern "C"
{
#include <keyutils.h>
}

char PrivateKey::masterPassphraseName[MASTER_PASSPHRASE_MAX_NAME_SIZE + 1] = MASTER_PASSPHRASE_DEFAULT_NAME;

int PrivateKey::masterPassphraseHandle = -1;

int PrivateKey::readMasterPassphraseCallback(char *buf, int size, int rwflag, void *u)
{
    if (masterPassphraseHandle < 0 || buf == nullptr || size <= 0)
    {
        return -1;
    }

    // ReadKernelKey writes up to MAX_KERNEL_KEY_SIZE bytes plus a terminator, but OpenSSL only
    // guarantees `size` bytes in buf: read into our own buffer, then copy what fits
    char passphrase[MAX_KERNEL_KEY_SIZE + 1];
    int passphraseLen = ReadKernelKey(masterPassphraseHandle, passphrase);

    // a truncated passphrase is a wrong passphrase: fail instead of passing part of it
    if (passphraseLen < 0 || passphraseLen > size)
    {
        SecureWipe(passphrase, sizeof(passphrase));
        return -1;
    }

    memcpy(buf, passphrase, passphraseLen);
    SecureWipe(passphrase, sizeof(passphrase));

    return passphraseLen;
}

bool PrivateKey::setMasterPassphraseName(const char *name, size_t len)
{
    if (name == nullptr || len == 0 || len > MASTER_PASSPHRASE_MAX_NAME_SIZE)
    {
        return false;
    }
    strncpy(masterPassphraseName, name, len);
    masterPassphraseName[len] = 0;
    return true;
}

int PrivateKey::searchPersistentMasterPassphrase()
{
    return (masterPassphraseHandle = SearchPersistentKernelKey(masterPassphraseName, KEY_SPEC_THREAD_KEYRING));
}

int PrivateKey::searchMasterPassphrase()
{
    return (masterPassphraseHandle = SearchKernelKey(masterPassphraseName, KEY_SPEC_THREAD_KEYRING));
}

int PrivateKey::createMasterPassphrase(const char *passphrase, size_t len)
{
    return (masterPassphraseHandle = CreateKernelKey(passphrase, len, masterPassphraseName, KEY_SPEC_THREAD_KEYRING));
}

int PrivateKey::createPersistentMasterPassphrase(const char *passphrase, size_t len)
{
    return (masterPassphraseHandle = CreatePersistentKernelKey(passphrase, len, masterPassphraseName, KEY_SPEC_THREAD_KEYRING));
}

bool PrivateKey::removeMasterPassphrase()
{
    auto result = RemoveKernelKey(masterPassphraseHandle);
    masterPassphraseHandle = -1;
    return result;
}

void PrivateKey::setKeyFromBio(void *bio, char *passphrase)
{
    this->setKey(PEM_read_bio_PrivateKey((BIO *)bio, nullptr, passphrase ? nullptr : readMasterPassphraseCallback, passphrase));
}

void PrivateKey::setKeyFromFile(FILE *file, char *passphrase)
{
    this->setKey(PEM_read_PrivateKey(file, nullptr, passphrase ? nullptr : readMasterPassphraseCallback, passphrase));
}
#else
// no master passphrase on Android: without an explicit passphrase, refuse instead of prompting
void PrivateKey::setKeyFromBio(void *bio, char *passphrase)
{
    this->setKey(PEM_read_bio_PrivateKey((BIO *)bio, nullptr, passphrase ? nullptr : NoPassphraseCallback, passphrase));
}

void PrivateKey::setKeyFromFile(FILE *file, char *passphrase)
{
    this->setKey(PEM_read_PrivateKey(file, nullptr, passphrase ? nullptr : NoPassphraseCallback, passphrase));
}
#endif
