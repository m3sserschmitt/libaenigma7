// SPDX-License-Identifier: MIT
// Copyright (c) 2022-2026 Romulus-Emanuel Ruja <romulus.ruja@aenigma.ro>

#ifndef PRIVATE_KEY_HH
#define PRIVATE_KEY_HH

#include "AsymmetricKey.hh"

class PrivateKey : public AsymmetricKey
{
private:
#ifndef __ANDROID__
    // shared by all threads, guarded by a mutex (see PrivateKey.cc)
    static char masterPassphraseName[];

    // per thread: the key lives in the creating thread's keyring, which other threads cannot read
    static thread_local int masterPassphraseHandle;

    // a handle >= 0 becomes this thread's master passphrase; a failure keeps the current one
    static int keepHandleOnSuccess(int handle);

    static bool isValidMasterPassphraseName(const char *name, size_t len);

    // removes the key; if it is this thread's master passphrase, the thread no longer has one
    static bool removeKey(int handle);

    static int readMasterPassphraseCallback(char *buf, int size, int rwflag, void *u);
#endif
protected:
    void setKeyFromBio(void *bio, char *passphrase) override;

    void setKeyFromFile(FILE *file, char *passphrase) override;

public:
    PrivateKey() : AsymmetricKey() {}
    PrivateKey(const PrivateKey &) = delete;
    const PrivateKey &operator=(const PrivateKey &) = delete;
#ifndef __ANDROID__
    static bool setMasterPassphraseName(const char *name, size_t len);
    static int getMasterPassphraseName(char *name, size_t capacity);
    static int createMasterPassphrase(const char *passphrase, size_t len);
    static int createPersistentMasterPassphrase(const char *passphrase, size_t len);
    static int searchPersistentMasterPassphrase();
    static int searchMasterPassphrase();
    static bool removeMasterPassphrase();

    // as above, with the given name instead of the shared one, which they leave unchanged
    static int createNamedMasterPassphrase(const char *name, size_t nameLen, const char *passphrase, size_t len);
    static int createNamedPersistentMasterPassphrase(const char *name, size_t nameLen, const char *passphrase, size_t len);
    static int searchNamedMasterPassphrase(const char *name, size_t nameLen);
    static int searchNamedPersistentMasterPassphrase(const char *name, size_t nameLen);
    static bool removeNamedMasterPassphrase(const char *name, size_t nameLen);
    static bool removeNamedPersistentMasterPassphrase(const char *name, size_t nameLen);
#endif
};

#endif
