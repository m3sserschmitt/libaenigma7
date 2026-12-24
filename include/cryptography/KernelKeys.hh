// SPDX-License-Identifier: MIT
// Copyright (c) 2022-2026 Romulus-Emanuel Ruja <romulus.ruja@aenigma.ro>

#ifndef __ANDROID__
#ifndef KERNEL_KEYS_HH
#define KERNEL_KEYS_HH

extern "C"
{
    int CreateKernelKey(const char *keyMaterial, unsigned int keyMaterialSize, const char *description, int ringId);

    int CreatePersistentKernelKey(const char *keyMaterial, unsigned int keyMaterialSize, const char *description, int ringId);

    // Copies the key's material into data, followed by a terminating 0, and returns its length; -1 on
    // failure (invalid key, not readable, or larger than GetKernelKeyMaxSize()). The key and its
    // terminator must fit in dataCapacity bytes: otherwise -1 is returned and data is left untouched.
    int ReadKernelKeyEx(int keyId, char *data, unsigned int dataCapacity);

    // As ReadKernelKeyEx, but without the buffer size: data must hold GetKernelKeyMaxSize() + 1 bytes,
    // whatever the size of the key. Prefer ReadKernelKeyEx, which cannot write past a smaller buffer.
    int ReadKernelKey(int keyId, char *data);

    bool RemoveKernelKey(int keyId);

    int SearchKernelKey(const char *description, int ringId);

    int SearchPersistentKernelKey(const char *description, int ringId);

    int GetKernelKeyMaxSize();

    // KERNEL_KEY_TYPE: the type of the keys the functions above create and search, "user". A static
    // string: do not free it.
    const char *GetKernelKeyType();
}
#endif
#endif
