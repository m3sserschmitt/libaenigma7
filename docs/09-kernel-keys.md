# 9. Kernel keys

**Abstract.** This chapter describes the low-level functions that store, find, read and remove keys
in the Linux kernel keyring. The master passphrase (Chapter 8) is built on them. Most callers never
need them directly. The chapter lists the functions and their limits, and compares the two functions
that read a key, `ReadKernelKeyEx` and `ReadKernelKey`. The feature exists on Linux only.

## 9.1 Overview

The Linux kernel keyring stores small secrets in kernel memory. Each key has a type, a description
and permissions, and belongs to one or more *keyrings*: per thread, per process, per session, per
user, or the user's persistent keyring. The library uses keys of type `user` only, through
`libkeyutils`.

## 9.2 Functions

**Table 9.1:** Kernel key functions.

| Function | Purpose | Returns |
|---|---|---|
| `CreateKernelKey(material, size, description, ringId)` | Adds a key to the keyring `ringId` | Key id, or `-1` |
| `CreatePersistentKernelKey(material, size, description, ringId)` | Adds a key to the user's persistent keyring, which is linked into `ringId` | Key id, or `-1` |
| `SearchKernelKey(description, ringId)` | Finds a key from `ringId`, including the keyrings linked into it | Key id, or `-1` |
| `SearchPersistentKernelKey(description, ringId)` | Finds a key in the user's persistent keyring, which is linked into `ringId` | Key id, or `-1` |
| `ReadKernelKeyEx(keyId, data, dataCapacity)` | Copies the key into `data` (7.2) | Length, or `-1` |
| `ReadKernelKey(keyId, data)` | Copies the key into `data`, assuming room for the largest key | Length, or `-1` |
| `RemoveKernelKey(keyId)` | Invalidates the key, which removes it from every keyring | `true` or `false` |
| `GetKernelKeyMaxSize()` | 256, the largest key | |
| `GetKernelKeyType()` | `"user"`, the type of the keys these functions create and search (7.2) | A static string |

`ringId` is one of the special keyring ids of `keyutils.h`, such as `KEY_SPEC_THREAD_KEYRING`; the
keyring is created if it does not exist yet. The master passphrase always uses the thread keyring.

`material` is 1 to 256 bytes; it is copied as given and may contain zero bytes. New keys get
possessor permissions only: view, read, write, search and set attributes. If the permissions cannot
be set, the key is invalidated and the function fails.

If the keyring already holds a key of type `user` with the same description, the kernel updates that
key with the new material and the function returns its id, instead of adding a second key. A failure
to set the permissions then invalidates the existing key.

## 9.3 Reading a key

### 9.3.1 ReadKernelKeyEx

`ReadKernelKeyEx` copies the key, followed by a zero byte, into `data`, and returns the key's length
without the zero byte. The key and the zero byte must fit into `dataCapacity` bytes, so the key must
be shorter than `dataCapacity`; otherwise the function returns `-1` and writes nothing. A key longer
than `GetKernelKeyMaxSize()` (256 bytes), which only other programs can create, always gives `-1`,
whatever the capacity.

**Listing 9.1:** Reading a key into a buffer of known size.

```c++
char buffer[64];
int length = ReadKernelKeyEx(keyId, buffer, sizeof(buffer));
if (length >= 0)
{
    // use buffer, then wipe it: it holds a secret
    OPENSSL_cleanse(buffer, sizeof(buffer));
}
```

### 9.3.2 ReadKernelKey

`ReadKernelKey` has no capacity argument. It assumes that `data` holds `GetKernelKeyMaxSize() + 1`
bytes (257), whatever the length of the key. A smaller buffer is overrun when the key is as long as
the buffer or longer, since the zero byte must fit after it.

**Table 9.2:** `ReadKernelKeyEx` and `ReadKernelKey` compared.

| | `ReadKernelKeyEx` (7.2) | `ReadKernelKey` |
|---|---|---|
| Knows the buffer's size | Yes | No; assumes 257 bytes |
| Key as long as the buffer or longer (no room for the zero byte) | Returns `-1`, writes nothing | **Writes past the end of the buffer** |
| Correct with a 257-byte buffer | Yes | Yes |

`ReadKernelKey` remains for existing callers (Chapter 11); it now calls `ReadKernelKeyEx` with a
capacity of 257. New code should use `ReadKernelKeyEx`.

## 9.4 Summary

The kernel key functions add, find, read and remove `user` keys of up to 256 bytes in the Linux
kernel keyring, in a given keyring or in the user's persistent keyring. New keys are readable only
by their possessor. `ReadKernelKeyEx` reads a key into a buffer of a given size and writes nothing
if it does not fit; the older `ReadKernelKey` assumes a 257-byte buffer.
