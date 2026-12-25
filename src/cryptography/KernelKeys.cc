// SPDX-License-Identifier: MIT
// Copyright (c) 2022-2026 Romulus-Emanuel Ruja <romulus.ruja@aenigma.ro>

#ifndef __ANDROID__
#include "cryptography/KernelKeys.hh"
#include "cryptography/Constants.hh"
#include "cryptography/SecureMemory.hh"

#include <stdio.h>
#include <unistd.h>
// keyutils < 1.6.3 ships a header without __cplusplus guards; without this the
// symbols get C++ name mangling and fail to resolve against libkeyutils.
extern "C"
{
#include <keyutils.h>
}
#include <cstring>
#include <sys/fsuid.h>

extern "C" int CreatePersistentKernelKey(const char *keyMaterial, unsigned int keyMaterialSize, const char *description, int ringId)
{
    if (keyMaterial == NULL || keyMaterialSize == 0 || description == NULL || keyMaterialSize > MAX_KERNEL_KEY_SIZE)
    {
        return -1;
    }

    key_serial_t ring = keyctl_get_persistent(-1, ringId);

    if (ring < 0)
    {
        return -1;
    }

    key_serial_t handle = add_key(KERNEL_KEY_TYPE, description, keyMaterial, keyMaterialSize, ring);

    if (handle < 0)
    {
        return -1;
    }

    if (keyctl_setperm(handle, KEY_POS_VIEW | KEY_POS_READ | KEY_POS_WRITE | KEY_POS_SEARCH | KEY_POS_SETATTR) == -1)
    {
        keyctl(KEYCTL_INVALIDATE, handle);
        return -1;
    }

    return handle;
}

extern "C" int CreateKernelKey(const char *keyMaterial, unsigned int keyMaterialSize, const char *description, int ringId)
{
    if (keyMaterial == NULL || keyMaterialSize == 0 || description == NULL || keyMaterialSize > MAX_KERNEL_KEY_SIZE)
    {
        return -1;
    }

    key_serial_t ring = keyctl_get_keyring_ID(ringId, 1);

    if (ring < 0)
    {
        return -1;
    }

    key_serial_t handle = add_key(KERNEL_KEY_TYPE, description, keyMaterial, keyMaterialSize, ring);

    if (handle < 0)
    {
        return -1;
    }

    // add_key has already linked the key into ring: a separate KEYCTL_LINK is redundant, and when it
    // failed it returned -1 while leaving the new key in the keyring
    if (keyctl_setperm(handle, KEY_POS_VIEW | KEY_POS_READ | KEY_POS_WRITE | KEY_POS_SEARCH | KEY_POS_SETATTR) == -1)
    {
        keyctl(KEYCTL_INVALIDATE, handle);
        return -1;
    }

    return handle;
}

extern "C" int ReadKernelKeyEx(int keyId, char *data, unsigned int dataCapacity)
{
    if (keyId < 0 || data == NULL || dataCapacity == 0)
    {
        return -1;
    }

    // on the stack, so this cannot throw: it runs inside an OpenSSL (C) password callback
    char buffer[MAX_KERNEL_KEY_SIZE + 1];
    ssize_t bytesRead = keyctl_read(keyId, buffer, MAX_KERNEL_KEY_SIZE);

    // the key and its terminator must fit in data: otherwise nothing is written
    if (bytesRead < 0 || bytesRead > MAX_KERNEL_KEY_SIZE || (size_t)bytesRead >= dataCapacity)
    {
        SecureWipe(buffer, sizeof(buffer));
        return -1;
    }

    memcpy(data, buffer, bytesRead);
    data[bytesRead] = 0;

    // a plain memset of a stack buffer that is about to go out of scope is easily optimised away
    SecureWipe(buffer, sizeof(buffer));

    return bytesRead;
}

extern "C" int ReadKernelKey(int keyId, char *data)
{
    // the capacity ReadKernelKey has always assumed: the largest key plus its terminator
    return ReadKernelKeyEx(keyId, data, MAX_KERNEL_KEY_SIZE + 1);
}

extern "C" bool RemoveKernelKey(int keyId)
{
    if (keyId < 0)
    {
        return 0;
    }

    return keyctl_invalidate(keyId) != -1;
}

extern "C" int SearchKernelKey(const char *description, int ringId)
{
    if (description == NULL)
    {
        return -1;
    }

    key_serial_t ring = keyctl_get_keyring_ID(ringId, 1);

    if (ring < 0)
    {
        return -1;
    }

    key_serial_t keyId = keyctl_search(ring, KERNEL_KEY_TYPE, description, 0);

    return keyId < 0 ? -1 : keyId;
}

extern "C" int SearchPersistentKernelKey(const char *description, int ringId)
{
    if (description == NULL)
    {
        return -1;
    }

    key_serial_t ring = keyctl_get_persistent(-1, ringId);

    if (ring < 0)
    {
        return -1;
    }

    key_serial_t keyId = keyctl_search(ring, KERNEL_KEY_TYPE, description, 0);

    if (keyId < 0)
    {
        return -1;
    }

    return keyId < 0 ? -1 : keyId;
}

extern "C" int GetKernelKeyMaxSize()
{
    return MAX_KERNEL_KEY_SIZE;
}

extern "C" const char *GetKernelKeyType()
{
    return KERNEL_KEY_TYPE;
}

#endif
