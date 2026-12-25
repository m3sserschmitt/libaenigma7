# 11. Version history and migration

**Abstract.** This chapter lists what changed in each version of the 7.x series and how to move an
application to the newer functions. It first states the compatibility rules of the series and gives
an overview of the releases. It then describes each version, newest first: 7.2, which adds safer
forms of some functions next to the existing ones; 7.1.3, which fixes the arm64 build; 7.1.2, which
fixes the defects found by an audit of the library without adding functions; 7.1.1; and 7.1.0, which
added the persistent master passphrase.

## 11.1 Compatibility rules

- All 7.x versions have the same `soname`, `libaenigma.so.7`. A program built against any 7.x
  version runs with any later 7.x version without being rebuilt.
- These rules cover the interface of `Aenigma.hh` and `KernelKeys.hh`: the `extern "C"` functions,
  the constants of `Constants.hh`, and the `EncrypterResult` that `RunEx` returns. The other classes
  in `include/cryptography` (contexts, the builder, machines, keys) are internal: they may change in
  any version, and code that uses them directly must be rebuilt with every version. In 7.2, for
  example, `CryptoContext` gained a member and a constructor argument.
- A minor version adds functions and fixes behaviour; a patch version only fixes behaviour. Neither
  removes an exported function or changes its arguments.
- When a function cannot be made safe without changing its arguments, a new function with the
  suffix `Ex` is added next to it. The old function stays, with its old behaviour, at least until the
  next major version. It is not marked as deprecated.
- A fix may make a function reject input that it used to accept, when that input was invalid and led
  to wrong results or undefined behaviour. A correct program sees no difference. Every such change is
  listed in this chapter.

## 11.2 Releases

**Table 11.1:** Releases of the 7.x series.

| Version | Tag | Date | Contents |
|---|---|---|---|
| 7.2.0 | not yet released | | New `Ex`, `Named` and getter functions, `FreeOnion`, and further fixes (Section 11.3) |
| 7.1.3 | `v7.1.3` | 2026-12-25 | Fixed arm64 cross-compilation; no library changes (Section 11.4) |
| 7.1.2 | `v7.1.2` | 2026-12-23 | Fixes from the audit; no new functions (Section 11.5) |
| 7.1.1 | `v7.1.1` | 2026-09-10 | Newer OpenSSL for the Android build (Section 11.6) |
| 7.1.0 | `7.1.0` | 2026-08-18 | Persistent master passphrase (Section 11.7) |
| 7.0.0 | `v7.0.0` | 2026-07-09 | First release of the series |
| 7.0.0 beta 1 | `v7.0.0-beta1` | 2024-10-28 | Pre-release of 7.0.0 |

Versions 7.1.0 and 7.1.1 were built with the version number 7.0.0 in `CMakeLists.txt`, so their
library file is named `libaenigma.so.7.0.0`. Their `soname`, `libaenigma.so.7`, is correct. From
7.1.2 on, the file name carries the real version.

## 11.3 Version 7.2

### 11.3.1 New functions

**Table 11.2:** Functions added in 7.2, and the existing functions they stand next to.

| New | Existing, still supported | Difference |
|---|---|---|
| `UnsealOnionEx` | `UnsealOnion` | Takes the onion's length; rejects truncated, forged and padded onions |
| `ReadKernelKeyEx` | `ReadKernelKey` | Takes the buffer's capacity; writes nothing if the key does not fit |
| `FreeOnion` | `delete[]` on the result of `SealOnion` | Works from any language |
| `CreateNamedMasterPassphrase`, `CreateNamedPersistentMasterPassphrase`, `SearchNamedMasterPassphrase`, `SearchNamedPersistentMasterPassphrase`, `RemoveNamedMasterPassphrase`, `RemoveNamedPersistentMasterPassphrase` | The same functions without `Named`, with `SetMasterPassphraseName` | The name is given in each call; the shared default name is not used |
| `GetSymmetricKeySize`, `GetAesGcmIvSize`, `GetAesGcmTagSize`, `GetOnionHeaderSize`, `GetMaxOnionEnvelopeSize`, `GetMasterPassphraseMaxNameSize`, `GetMasterPassphraseDefaultName`, `GetKernelKeyType` | The macros of `Constants.hh` | Callers in any language can read the sizes, limits and names (Table 2.2) |
| `GetMasterPassphraseName` | None | Returns the name set by `SetMasterPassphraseName` (Section 8.3.1) |
| `GetLibraryVersion` | None; the version was known only from the file name | Callers can check at run time which version they loaded (Table 2.6) |

### 11.3.2 Moving to UnsealOnionEx

`UnsealOnion` trusts the 2-byte length prefix of the onion and reads that many bytes, even past the
end of the buffer. `UnsealOnionEx` takes the length of the buffer and accepts the onion only if it is
exactly `DecodeOnionSize(onion) + 2` (Section 7.5.1).

**Listing 11.1:** Moving to `UnsealOnionEx`.

```c++
// 7.1.x
const unsigned char *out = UnsealOnion(ctx, onion, len);
```

```c++
// 7.2
const unsigned char *out = UnsealOnionEx(ctx, onion, onionLen, len);
```

`onionLen` is the length of the onion as received, not the size of the buffer it was received into.
Callers that already check the length before `UnsealOnion`, as the node does, can drop that check.

### 11.3.3 Moving to ReadKernelKeyEx

**Listing 11.2:** Moving to `ReadKernelKeyEx`.

```c++
// 7.1.x: buffer must hold 257 bytes
char buffer[257];
int length = ReadKernelKey(keyId, buffer);
```

```c++
// 7.2: any buffer size
char buffer[64];
int length = ReadKernelKeyEx(keyId, buffer, sizeof(buffer));
```

### 11.3.4 Moving to FreeOnion

**Listing 11.3:** Moving to `FreeOnion`.

```c++
// 7.1.x (C++ only)
delete[] onion;

// 7.2 (any language)
FreeOnion(onion);
```

### 11.3.5 Moving to the named master passphrase functions

**Listing 11.4:** Moving to the named functions.

```c++
// 7.1.x: the name is shared by all threads
SetMasterPassphraseName("my-service");
CreatePersistentMasterPassphrase(passphrase);

// 7.2: the name is given in each call
CreateNamedPersistentMasterPassphrase("my-service", passphrase);
```

`RemoveMasterPassphrase` removes the thread's current master passphrase, whichever function set it.
`RemoveNamed...(name)` removes the key with that name (Section 8.4).

### 11.3.6 Renamed constant and header

`ONION_LENGTH_BYTES` in `Constants.hh` is now `ONION_HEADER_SIZE`, matching `GetOnionHeaderSize()`.
The old name remains as an alias with the same value, so code that uses it still compiles; it will be
removed in 8.0. Compiled programs are not affected, since a macro leaves nothing in the library.

The internal header `contracts/ICryptoContextBuilderaAesOperation.hh` is now
`contracts/ICryptoContextBuilderAesOperation.hh`, without the stray `a`. `Aenigma.hh` includes it
through the other headers, so callers that include `Aenigma.hh` are not affected; code that included
the old file name directly must use the new one (Section 11.1).

### 11.3.7 Return type of GetAesGcmCiphertextSize

`GetAesGcmCiphertextSize` returns an `int` instead of an `unsigned int`, so that it can report a
failure with `-1`, like the other size helpers. For every valid plaintext size the value is the same,
and the binary interface is unchanged: a program built against 7.1 still runs. Callers that store
the result in an `unsigned int`, or declare the function with an unsigned result in another language
(`uint` in C#), should change to a signed type and test the result with `< 0`; a C++ comparison with
an unsigned value may now give a sign-compare warning.

### 11.3.8 Fixes

These fixes are not in 7.1.2 or 7.1.3.

- When `SealOnion` fails part-way, the layer it was sealing is wiped before it is freed: it still held
  the next address and the payload unencrypted, for the innermost layer the plaintext.
- `RunVerification` returns `false` for a context that is not a verification context, without
  running it. Before, such a context ran on the input; an encryption or signature context succeeded,
  and `RunVerification` returned `true`, as if the signature were valid.
- `UnsealOnionEx` and `UnsealOnion` refuse a context that is not a private-key decryption context,
  without running it. Before, an asymmetric encryption context, for example, encrypted the envelope
  and its ciphertext was returned as if it were the next address and inner layer.
- The size helpers no longer wrap around. A size larger than `INT_MAX`, as input or as result, is
  reported as `-1`. Before, `GetAesGcmCiphertextSize(UINT_MAX - 10)` returned `17`, and
  `GetEnvelopeSize` and `GetSignedDataSize` overflowed to negative values.

## 11.4 Version 7.1.3

Version 7.1.3 changes no code of the library. It fixes `toolchain-arm64.cmake`, which could not find
the arm64 OpenSSL and keyutils libraries when cross-compiling on Debian and Ubuntu: it searched the
multiarch directories as if they were separate system roots, and `pkg-config` returned the host's
OpenSSL. The README now also describes the apt setup that Ubuntu needs to install arm64 packages.

## 11.5 Version 7.1.2

Version 7.1.2 adds no functions. It fixes the defects found by an audit of the library. The tables
below compare it with all earlier 7.x versions, which behave the same in these respects.

**Table 11.3:** Input that 7.1.2 rejects, and what 7.1.1 and earlier did with it.

| Input | 7.1.1 and earlier |
|---|---|
| `nullptr` arguments to the master passphrase functions and to `SealOnion` | Crashed |
| `nullptr` input with a non-zero length | Processed uninitialised memory |
| Symmetric ciphertext shorter than 28 bytes; envelopes shorter than `N + 28`; signed data shorter than `N` | Read outside the buffer |
| Inputs longer than `INT_MAX` bytes | Lengths turned negative inside OpenSSL |
| Onion layers longer than 65 535 bytes | The length prefix was cut to 16 bits |
| Master passphrases over 256 bytes, names over 1 024 bytes, empty names | Cut short, or accepted |
| A master passphrase longer than OpenSSL's buffer | Written past that buffer |
| Addresses that are not 64 hexadecimal characters | Parsed loosely with `std::stoi` |
| Invalid or `nullptr` keys | A context that could not be used was returned |

**Table 11.4:** Behaviour that changed in 7.1.2.

| Area | 7.1.2 | 7.1.1 and earlier |
|---|---|---|
| Master passphrase handle | Kept per thread; a failed create or search keeps the current one | One handle for the whole process, overwritten by any thread, also on failure |
| Default master passphrase name | Guarded by a mutex | Not guarded |
| Encrypted key without a passphrase | Loading fails | On Android, OpenSSL could ask on the terminal; on Linux, private keys already failed |
| IV generation failure | Encryption fails | Encrypted with an uninitialised IV |
| `GetOpenSslVersion` | The OpenSSL loaded at run time | The OpenSSL the library was built with |
| Exceptions and allocation failures | Never cross the interface; nothing leaks | Could cross the interface |
| Freed secrets | Wiped with `OPENSSL_cleanse`, including unchecked plaintext | Wiped with `memset`, which the compiler may remove, and not on every path |

Callers that relied on the handle being shared by all threads must now create or search the master
passphrase on each thread that loads keys (Section 3.3). Callers that do all their key work on one
thread, as the node does, are not affected.

`Constants.hh` gained `MAX_ONION_ENVELOPE_SIZE` (65 535): the largest envelope an onion layer's size
header can describe (Section 7.4.1).

7.1.2 also changed the build and the tests: C++17 is required, also of programs that link the
library through its CMake target, OpenSSL 3 and `libkeyutils` are
looked up when the build is configured, the code is built with `-Wall -Wextra`, new build options
turn on sanitizers, the test suite was rewritten, and a continuous integration workflow runs on every
push (Chapter 13).

## 11.6 Version 7.1.1

Version 7.1.1 changes no code of the library. The script `build-openssl-android.sh` builds OpenSSL
3.5.8 for the Android libraries.

## 11.7 Version 7.1.0

Version 7.1.0 added the persistent master passphrase and the functions to find a master passphrase
that already exists (Chapter 8):

**Table 11.5:** Functions added in 7.1.0.

| Function | Purpose |
|---|---|
| `CreatePersistentMasterPassphrase` | Stores the master passphrase in the user's persistent keyring |
| `SearchPersistentMasterPassphrase` | Finds it there |
| `SearchMasterPassphrase` | Finds a master passphrase from the thread keyring |
| `CreatePersistentKernelKey`, `SearchPersistentKernelKey` | The kernel key functions they are built on (Chapter 9) |

It also changed two existing functions:

- `CreateKernelKey`, and with it `CreateMasterPassphrase`, gives new keys possessor permissions only
  (Section 9.2), and invalidates the key and fails if the permissions cannot be set. Before, keys kept
  the kernel's default permissions.
- `RemoveKernelKey`, and with it `RemoveMasterPassphrase`, invalidates the key, which removes it from
  every keyring. Before, it only unlinked the key from its keyring.

It also removed the macro `KERNEL_KEY_KEYRING` from `Constants.hh`. Code that used it no longer
compiles and should pass a keyutils keyring id, such as `KEY_SPEC_THREAD_KEYRING`, instead. Compiled
programs are not affected.

## 11.8 Summary

All 7.x versions share the `soname` `libaenigma.so.7`, only add functions, and keep the old ones.
Version 7.1.0 added the persistent master passphrase. Version 7.1.2 fixed the defects found by the
audit: invalid input is rejected, secrets are wiped, exceptions never cross the interface, and the
master passphrase belongs to a thread; 7.1.3 fixed the arm64 build. Version 7.2 adds
`UnsealOnionEx`, `ReadKernelKeyEx`, `FreeOnion`, the named master passphrase functions,
`GetMasterPassphraseName`, and getters for the constants and the library version, which new code
should use, and fixes `RunVerification`, the unseal functions and the size helpers.
