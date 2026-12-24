// SPDX-License-Identifier: MIT
// Copyright (c) 2022-2026 Romulus-Emanuel Ruja <romulus.ruja@aenigma.ro>

#include "cryptography/PrivateKey.hh"
#include "cryptography/Constants.hh"
#include "cryptography/Aenigma.hh"
#include "cryptography/KernelKeys.hh"
#include "cryptography/SecureMemory.hh"

#include <cstring>
#include <openssl/bio.h>
#include <pthread.h>
#include <openssl/pem.h>

#ifndef __ANDROID__
// see KernelKeys.cc: older keyutils headers lack __cplusplus guards
extern "C"
{
#include <keyutils.h>
}

char PrivateKey::masterPassphraseName[MASTER_PASSPHRASE_MAX_NAME_SIZE + 1] = MASTER_PASSPHRASE_DEFAULT_NAME;

thread_local int PrivateKey::masterPassphraseHandle = -1;

// a pthread mutex rather than std::mutex: locking reports errors instead of throwing, and
// these functions sit behind the C API; statically initialised, so no initialisation order issue
static pthread_mutex_t masterPassphraseNameMutex = PTHREAD_MUTEX_INITIALIZER;

// in an unnamed namespace: a class cannot be static, and this keeps it private to this file
namespace
{
    class MasterPassphraseNameLock
    {
    public:
        MasterPassphraseNameLock() { pthread_mutex_lock(&masterPassphraseNameMutex); }
        ~MasterPassphraseNameLock() { pthread_mutex_unlock(&masterPassphraseNameMutex); }
        MasterPassphraseNameLock(const MasterPassphraseNameLock &) = delete;
        MasterPassphraseNameLock &operator=(const MasterPassphraseNameLock &) = delete;
    };
}

int PrivateKey::keepHandleOnSuccess(int handle)
{
    if (handle >= 0)
    {
        masterPassphraseHandle = handle;
    }

    return handle;
}

int PrivateKey::readMasterPassphraseCallback(char *buf, int size, int, void *)
{
    if (masterPassphraseHandle < 0 || buf == nullptr || size <= 0)
    {
        return -1;
    }

    // the kernel key is read with its terminator, which OpenSSL does not want and may not have room
    // for in buf (it guarantees `size` bytes): read into our own buffer, then copy what fits
    char passphrase[MAX_KERNEL_KEY_SIZE + 1];
    int passphraseLen = ReadKernelKeyEx(masterPassphraseHandle, passphrase, sizeof(passphrase));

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

bool PrivateKey::isValidMasterPassphraseName(const char *name, size_t len)
{
    return name != nullptr && len > 0 && len <= MASTER_PASSPHRASE_MAX_NAME_SIZE;
}

bool PrivateKey::setMasterPassphraseName(const char *name, size_t len)
{
    if (not isValidMasterPassphraseName(name, len))
    {
        return false;
    }
    // len was checked above and the buffer has room for the terminator, written below
    MasterPassphraseNameLock lock;
    memcpy(masterPassphraseName, name, len);
    masterPassphraseName[len] = 0;
    return true;
}

int PrivateKey::getMasterPassphraseName(char *name, size_t capacity)
{
    if (name == nullptr)
    {
        return -1;
    }
    // copied under the lock: another thread may change the name at any time, so a pointer to the
    // shared buffer could be read while it is being rewritten
    MasterPassphraseNameLock lock;
    size_t len = strnlen(masterPassphraseName, MASTER_PASSPHRASE_MAX_NAME_SIZE);
    if (len >= capacity)
    {
        return -1;
    }
    memcpy(name, masterPassphraseName, len);
    name[len] = 0;
    return (int)len;
}

int PrivateKey::searchPersistentMasterPassphrase()
{
    MasterPassphraseNameLock lock;
    return keepHandleOnSuccess(SearchPersistentKernelKey(masterPassphraseName, KEY_SPEC_THREAD_KEYRING));
}

int PrivateKey::searchMasterPassphrase()
{
    MasterPassphraseNameLock lock;
    return keepHandleOnSuccess(SearchKernelKey(masterPassphraseName, KEY_SPEC_THREAD_KEYRING));
}

int PrivateKey::createMasterPassphrase(const char *passphrase, size_t len)
{
    MasterPassphraseNameLock lock;
    return keepHandleOnSuccess(CreateKernelKey(passphrase, len, masterPassphraseName, KEY_SPEC_THREAD_KEYRING));
}

int PrivateKey::createPersistentMasterPassphrase(const char *passphrase, size_t len)
{
    MasterPassphraseNameLock lock;
    return keepHandleOnSuccess(CreatePersistentKernelKey(passphrase, len, masterPassphraseName, KEY_SPEC_THREAD_KEYRING));
}

// The named variants take the name from the caller: no shared state is read, so no lock is needed.
int PrivateKey::searchNamedPersistentMasterPassphrase(const char *name, size_t nameLen)
{
    if (not isValidMasterPassphraseName(name, nameLen))
    {
        return -1;
    }
    return keepHandleOnSuccess(SearchPersistentKernelKey(name, KEY_SPEC_THREAD_KEYRING));
}

int PrivateKey::searchNamedMasterPassphrase(const char *name, size_t nameLen)
{
    if (not isValidMasterPassphraseName(name, nameLen))
    {
        return -1;
    }
    return keepHandleOnSuccess(SearchKernelKey(name, KEY_SPEC_THREAD_KEYRING));
}

int PrivateKey::createNamedMasterPassphrase(const char *name, size_t nameLen, const char *passphrase, size_t len)
{
    if (not isValidMasterPassphraseName(name, nameLen))
    {
        return -1;
    }
    return keepHandleOnSuccess(CreateKernelKey(passphrase, len, name, KEY_SPEC_THREAD_KEYRING));
}

int PrivateKey::createNamedPersistentMasterPassphrase(const char *name, size_t nameLen, const char *passphrase, size_t len)
{
    if (not isValidMasterPassphraseName(name, nameLen))
    {
        return -1;
    }
    return keepHandleOnSuccess(CreatePersistentKernelKey(passphrase, len, name, KEY_SPEC_THREAD_KEYRING));
}

bool PrivateKey::removeKey(int handle)
{
    if (handle < 0)
    {
        return false;
    }
    if (handle == masterPassphraseHandle)
    {
        masterPassphraseHandle = -1;
    }
    return RemoveKernelKey(handle);
}

// Remove what the matching search would find, without making it this thread's master passphrase.
bool PrivateKey::removeNamedMasterPassphrase(const char *name, size_t nameLen)
{
    return isValidMasterPassphraseName(name, nameLen) && removeKey(SearchKernelKey(name, KEY_SPEC_THREAD_KEYRING));
}

bool PrivateKey::removeNamedPersistentMasterPassphrase(const char *name, size_t nameLen)
{
    return isValidMasterPassphraseName(name, nameLen) && removeKey(SearchPersistentKernelKey(name, KEY_SPEC_THREAD_KEYRING));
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
