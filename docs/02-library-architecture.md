# 2. Library architecture

**Abstract.** This chapter describes how the library is built inside and the rules that apply to
every function of its interface. It shows how the C functions reach OpenSSL through a small
hierarchy of C++ classes, how a context is created, run and freed, who owns each buffer the library
returns, and how failures are reported.

## 2.1 Overview

The library has three layers:

1. **The C interface** (`include/cryptography/Aenigma.hh`, `src/cryptography/Aenigma.cc`). Plain
   `extern "C"` functions. They check their arguments, let no C++ exception escape and turn results
   into plain values.
2. **Contexts** (`CryptoContext` and the classes it is made of). A context holds one key and runs
   one kind of operation on the data it is given. Their headers are public, because `Aenigma.hh`
   includes them, but the classes are internal: callers use a context only through the C functions,
   and the classes may change in any version (Section 11.1).
3. **OpenSSL 3**, used only through its `EVP` interface. The library adds no cryptographic
   algorithm of its own.

On Linux, the master passphrase and kernel key functions (Chapters 8 and 9) also call the kernel
keyring through `libkeyutils`.

## 2.2 Source layout

**Table 2.1:** Files of the library.

| Files | Contents |
|---|---|
| `Aenigma.hh`, `Aenigma.cc` | The C interface, except the kernel key functions; onion building and removal |
| `KernelKeys.hh`, `KernelKeys.cc` | The kernel key functions (Chapter 9) |
| `Constants.hh` | Sizes and limits shared by all files (Table 2.2) |
| `CryptoContextBuilder.hh`, `contracts/*.hh` | The builder that puts a context together |
| `CryptoContext.hh`, `CryptoOperation.hh` | The context: a key, an OpenSSL context, a machine, and the operation it was built for |
| `CryptoMachine.hh`, `EncryptionMachine.hh`, `DecryptionMachine.hh` | Hold the input and output of a context and call the right operation |
| `EvpContext.hh`, `EvpCipherContext.*`, `SymmetricEvpCipherContext.*`, `AsymmetricEvpCipherContext.*`, `EvpMdContext.*` | Wrappers of OpenSSL's cipher and digest contexts |
| `Key.hh`, `SymmetricKey.hh`, `AsymmetricKey.*`, `PublicKey.*`, `PrivateKey.*` | Keys, and reading them from PEM text or files |
| `EncrypterData.hh`, `EncrypterResult.hh` | Buffers for input and output, wiped when freed |
| `SecureMemory.hh`, `SecureMemory.cc` | `SecureWipe`, which overwrites memory with `OPENSSL_cleanse` |

Headers are under `include/cryptography`, sources under `src/cryptography`.

**Table 2.2:** Constants (`Constants.hh`) and the functions that return them.

| Constant | Value | Meaning | Function |
|---|---|---|---|
| `SYMMETRIC_KEY_SIZE` | 32 | AES-256 key size | `GetSymmetricKeySize()` |
| `IV_SIZE` | 12 | AES-GCM nonce size | `GetAesGcmIvSize()` |
| `TAG_SIZE` | 16 | AES-GCM tag size | `GetAesGcmTagSize()` |
| `ADDRESS_SIZE` | 32 | Raw size of an address inside an onion | `GetAddressSize()` |
| `ONION_HEADER_SIZE` | 2 | Size of an onion layer's length prefix; `ONION_LENGTH_BYTES` before 7.2 | `GetOnionHeaderSize()` |
| `MAX_ONION_ENVELOPE_SIZE` | 65 535 | Largest envelope the prefix can describe | `GetMaxOnionEnvelopeSize()` |
| `MAX_KERNEL_KEY_SIZE` | 256 | Largest kernel key, and largest master passphrase (Linux only) | `GetKernelKeyMaxSize()` |
| `MASTER_PASSPHRASE_MAX_NAME_SIZE` | 1 024 | Longest master passphrase name (Linux only) | `GetMasterPassphraseMaxNameSize()` |
| `MASTER_PASSPHRASE_DEFAULT_NAME` | `aenigma_master_passphrase` | Default master passphrase name (Linux only) | `GetMasterPassphraseDefaultName()` |
| `KERNEL_KEY_TYPE` | `user` | Type of the kernel keys the library creates and searches (Linux only) | `GetKernelKeyType()` |

`Constants.hh` is a C++ header and its values are macros, which callers in other languages cannot
use. They call the functions instead, which return the same values. `GetMasterPassphraseDefaultName`
and `GetKernelKeyType` return a static string, which the caller must not free; the others return an
`int`.

## 2.3 Contexts

### 2.3.1 Parts of a context

A `CryptoContext` is made of three objects, created together and freed together:

- a **key**: a `SymmetricKey` (32 bytes), a `PublicKey` or a `PrivateKey` (an OpenSSL `EVP_PKEY`);
- an **OpenSSL context** that uses the key: a cipher context for encryption, an `EVP_MD_CTX` for
  signatures;
- a **machine** that holds the current input and output and calls the operation:
  `EncryptionMachine` (encrypt or sign) or `DecryptionMachine` (decrypt or check).

**Table 2.3:** The parts of each kind of context.

| Created by | Key | OpenSSL context | Machine |
|---|---|---|---|
| `CreateSymmetricEncryptionContext` | `SymmetricKey` | `SymmetricEvpCipherContext` | `EncryptionMachine` |
| `CreateSymmetricDecryptionContext` | `SymmetricKey` | `SymmetricEvpCipherContext` | `DecryptionMachine` |
| `CreateAsymmetricEncryptionContext...` | `PublicKey` | `AsymmetricEvpCipherContext` | `EncryptionMachine` |
| `CreateAsymmetricDecryptionContext...` | `PrivateKey` | `AsymmetricEvpCipherContext` | `DecryptionMachine` |
| `CreateSignatureContext...` | `PrivateKey` | `EvpMdContext` | `EncryptionMachine` |
| `CreateVerificationContext...` | `PublicKey` | `EvpMdContext` | `DecryptionMachine` |

### 2.3.2 Creating a context

Every `Create...Context` function runs the same chain of the builder (`CryptoContextBuilder`),
shown in Listing 2.1.

**Listing 2.1:** How a context is built.

```text
builder = CryptoContextBuilder::Create()
builder -> useAes() | useRsa()                         choose the algorithm family
        -> useEncryption() | useDecryption()           AES
         | useSealing() | useUnsealing()               RSA envelopes
         | useSignature() | useSignatureVerification() RSA signatures
        -> setKey(key [, passphrase]) | readKeyData(path [, passphrase])
        -> build()                                     the context, or nullptr
```

Each step that fails marks the whole build as failed, and `build()` then returns `nullptr`; the
parts made so far are freed. A context is therefore never returned with a missing or unreadable
key. Reading the key is the slow part: an RSA private key is parsed, and decrypted if it has a
passphrase. Callers should create a context once and run it many times.

### 2.3.3 Reading keys

- A symmetric key is 32 raw bytes, copied from the pointer the caller gives. There is no length
  argument; the caller must pass at least 32 bytes.
- A public or private key is PEM text (a C string) or the path of a PEM file. Only **RSA** keys are
  supported. The library does not check the key type, so a key of another type is accepted when the
  context is created and fails or misbehaves later (Section 5.2).
- A private key with a passphrase is decrypted with the `passphrase` argument. If the argument is
  `nullptr`, the library uses the calling thread's master passphrase (Chapter 8). On Android, and
  when no master passphrase is set, loading an encrypted key fails.
- The library never asks for a passphrase on the terminal. OpenSSL would do that by default when it
  has no passphrase; the library always gives it one: the explicit `passphrase`, or a callback that
  returns the master passphrase or fails.

### 2.3.4 Running a context

`Run`, `RunEx`, `RunVerification`, `UnsealOnionEx` and `UnsealOnion` all follow Listing 2.2.

**Listing 2.2:** Steps of one run.

```text
1. check the arguments; a call that fails here does not touch the context, and its previous
   output stays valid:
     ctx is not null; in is not null when inLen > 0; inLen <= INT_MAX
     RunVerification: ctx is a verification context
     UnsealOnion, UnsealOnionEx: ctx is a private-key decryption context
     UnsealOnionEx:   onionLen == DecodeOnionSize(onion) + 2
2. replace the previous input with a copy of in (the old input is wiped and freed)
3. run the operation
4. replace the previous output with the result, which may be an error
   (the old output is wiped and freed, even if the operation failed; if memory runs out during
   the operation, the old output may stay, still owned by the context)
5. Run, UnsealOnionEx, UnsealOnion:
                       return the output, or nullptr if the operation failed or the output
                       is larger than INT_MAX
   RunEx:              return the result object, or nullptr on failure
   RunVerification:    return whether the operation succeeded
```

A context keeps only its last input and output. The key stays loaded until the context is freed.
Table 2.4 follows the safe rule: treat the output as gone after any later call on the context, since
only calls rejected in step 1 keep it.

### 2.3.5 Freeing a context

`FreeContext` frees the machine, then the OpenSSL context, then the key: the reverse of the order in
which they depend on each other. Every buffer is wiped before it is freed (Section 2.6).
`FreeContext(nullptr)` does nothing.

## 2.4 Ownership of buffers

**Table 2.4:** Who owns what the library returns.

| Returned by | Owner | Valid until | Released by |
|---|---|---|---|
| `Run`, `RunEx`, `UnsealOnionEx`, `UnsealOnion` | The context | The next run of the same context, successful or not, or `FreeContext` | The library; the caller frees nothing |
| `SealOnion` | The caller | Released by the caller | `FreeOnion` (or `delete[]` from C++) |
| `GetOpenSslVersion` | OpenSSL | The end of the process | Nobody |
| `GetLibraryVersion`, `GetMasterPassphraseDefaultName`, `GetKernelKeyType` | The library (static strings) | The end of the process | Nobody |

A caller that needs a context's output after the next run must copy it. The node, for example,
copies every result into a managed array right after the call.

The library never takes ownership of a buffer the caller passes in. It copies what it needs.

## 2.5 Failure values

No function of the interface throws. Each one reports failure with a plain value:

**Table 2.5:** Failure values.

| Return type | Failure value |
|---|---|
| Pointer (`CryptoContext *`, output buffers) | `nullptr` |
| Length written to `outLen` or `plaintextLen` | `-1` |
| `int` handle | `-1` |
| `int` size from a size helper | Negative: `-1` for an invalid key or a result that does not fit an `int`; any negative value for input too short to be valid |
| `unsigned int` size (`DecodeOnionSize`) | `0`, which is also the value of a valid all-zero header, so check the pointer first |
| `bool` | `false` |

Test a size helper's result with `< 0`, never with `== -1`: `GetAesGcmPlaintextSize(5)`, for
example, is `-23`. The size helpers never wrap around: a size larger than `INT_MAX`, as input or
result, is reported as a failure (since 7.2; before, it wrapped). No operation accepts more than
`INT_MAX` bytes anyway.

A failure does not say why it happened. A wrong key, a changed ciphertext and an allocation failure
all look the same to the caller. This is intended for decryption and signature checks: an attacker
learns nothing from the reason. It makes debugging harder, which Chapter 12 lists as a known issue.

Functions that can allocate memory catch every exception, including `std::bad_alloc`, and return
their failure value. An exception that crossed the interface into C, Java or C# code would be
undefined behaviour. Section 13.3.3 describes how this is tested.

## 2.6 Memory hygiene

Every buffer that can hold a secret is overwritten with `OPENSSL_cleanse` (`SecureWipe`) before it
is freed:

- symmetric keys, when the context is freed;
- input and output buffers of a context (`EncrypterData`), when they are replaced or freed;
- the buffers the library allocates for OpenSSL to write into: the output buffer of each cipher and
  digest context, the IV, the tag, the encrypted AES key of an envelope and the signature being
  checked;
- the temporary buffers in which an output is assembled (IV ‖ ciphertext ‖ tag, envelopes, signed
  data);
- the plaintext of a failed AES-GCM decryption, which OpenSSL writes before it checks the tag;
- the library's copy of an explicit passphrase, and copies of a passphrase read from the kernel
  keyring;
- onion layer buffers in `SealOnion` (Chapter 7).

`OPENSSL_cleanse` is used instead of `memset` because a compiler may remove a `memset` of memory
that is freed right after. Private keys inside OpenSSL's `EVP_PKEY` are freed by OpenSSL, which
clears them itself.

The output of `SealOnion` is ciphertext only and is not wiped.

## 2.7 Version information

**Table 2.6:** Functions that describe the library's environment.

| Function | Returns |
|---|---|
| `GetOpenSslVersion()` | The version text of the OpenSSL library (`libcrypto`) loaded at run time, for example `"OpenSSL 3.0.2 15 Mar 2022"`. It can differ from the OpenSSL the library was built with. The string belongs to OpenSSL; do not free it. |
| `GetLibraryVersion()` | The version of this library, for example `"7.2.0"` (7.2). A static string; do not free it. |

`GetLibraryVersion` returns the version set in `CMakeLists.txt` when the library was built, which is
also part of the shared library's file name (`libaenigma.so.7.2.0`). Together with the `soname`, it
lets a caller check at run time which 7.x version it loaded (Section 11.1).

## 2.8 Summary

The library is a thin C interface over a few C++ classes that call OpenSSL's `EVP` functions. A
context joins a key, an OpenSSL context and a machine. It is built once, run many times and freed
with `FreeContext`. Its output belongs to it and lasts until its next run. Only the result of
`SealOnion` belongs to the caller, who frees it with `FreeOnion`. No exception leaves the library,
failures are plain values without a reason, and every buffer that can hold a secret is wiped before
it is freed.
