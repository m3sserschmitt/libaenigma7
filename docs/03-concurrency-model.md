# 3. Concurrency model

**Abstract.** This chapter describes what the library allows on several threads at once. It states
the one rule for contexts, explains which state the library shares between threads and how it is
protected, and shows why the master passphrase belongs to a thread. It ends with patterns that work
well for callers and with how thread safety is tested.

## 3.1 The rule for contexts

A context may be used by **one thread at a time**. Different threads may use different contexts at
the same time, with the same key or with different keys.

A context keeps its last input and output, and its OpenSSL context changes state while it runs
(Chapter 2). Two threads that ran the same context at once would overwrite each other's data. The
library does not lock contexts: a lock would slow down every call, and most callers never share one.

A context may move between threads, as long as one thread is done with it before the next one starts.
A caller that shares a context between threads must protect it with its own lock, and must copy the
output before releasing that lock, because the next run frees it (Table 2.4).

## 3.2 Shared state

**Table 3.1:** State that the library keeps outside contexts.

| State | Scope | Protection |
|---|---|---|
| Default master passphrase name (`SetMasterPassphraseName`) | Process | A `pthread` mutex, held while the name is read or changed |
| Master passphrase handle | Thread (`thread_local`) | None needed |
| Thread keyring | Thread (kernel) | None needed |
| Persistent keyring | Linux user (kernel) | The kernel |
| OpenSSL's global state | Process | OpenSSL 3, which is thread safe |

Every other function works only on its arguments and on the context it is given.

The name is guarded by a `pthread` mutex rather than `std::mutex`, because locking a `pthread`
mutex reports errors instead of throwing, and these functions sit behind the C interface. The mutex
is initialised statically, so it is ready before any thread can use it.

## 3.3 The master passphrase belongs to a thread

The master passphrase (Chapter 8) is stored in the kernel keyring, and the library keeps the handle
of the key it uses. Two facts decide its behaviour with threads:

1. A key created in the **thread keyring** can be found and read only by the thread that created it.
2. The handle is kept per thread, so each thread uses the key it created or found itself, and a
   failure on one thread does not change the key another thread uses. A persistent key, however,
   is shared by every thread and process that uses its name: if one of them replaces or removes it,
   the others are affected too (Section 8.6.1).

So each thread that creates a decryption or signature context with a `nullptr` passphrase must
first call a `Create...` or `Search...` master passphrase function itself. A passphrase created on
the main thread is not seen by worker threads. A persistent passphrase can be found from any thread,
but each thread must still search for it once, to set its own handle.

The default name is shared by all threads. A thread that changes it changes it for every thread. The
named functions (Section 8.3.2) take the name in each call and avoid this.

The passphrase is needed only while a context is being created. A context that exists does not
depend on the master passphrase any more, and can be used on any thread.

## 3.4 Patterns for callers

**Table 3.2:** Ways to use the library from several threads.

| Pattern | How | Fits |
|---|---|---|
| One context per thread | Each thread creates its own contexts and keeps them. | Long-running worker threads |
| Context per operation | Create a context, run it, free it. No context is shared. | Rare operations; operations with many different keys |
| Key thread | One thread creates all contexts that need the master passphrase; the contexts then run on any thread, one thread at a time each. | Callers whose threads come from a pool and change from call to call |

The node uses the third pattern. It creates every decryptor and signer on one dedicated thread,
which also does all work with the master passphrase. The decryptors and signers then run on .NET's
thread pool, one operation each, and are freed after use.

Different threads may hold different master passphrases and private keys at the same time. This is
covered by the test `ThreadsKeepDifferentPersistentPassphrasesByName` and by the stress test of
Section 3.5.

## 3.5 How thread safety is tested

- `tests/ConcurrencyTests.cc` runs eight threads at once. Each thread has its own master passphrase,
  its own symmetric key and its own contexts, and 20 times in a row encrypts, decrypts, signs,
  checks, and builds and removes an onion. Every result is compared with what was expected. The RSA
  keys come from three fixed key pairs, each re-encrypted under the thread's own passphrase, so some
  threads share a key pair while every thread loads it with a different passphrase. Generating eight
  RSA keys would make the test much slower, especially with ThreadSanitizer.
- The build option `LIBAENIGMA_ENABLE_TSAN` builds the library and the tests with ThreadSanitizer,
  which reports data races. The continuous integration runs this build on every push (Chapter 13).

## 3.6 Summary

A context belongs to one thread at a time; different contexts run in parallel without limit. The
only shared state of the library is the default master passphrase name, guarded by a mutex. The
master passphrase itself belongs to a thread: each thread must create or find it before it creates a
context with a `nullptr` passphrase. Once created, a context no longer needs the passphrase. Callers
choose between a context per thread, a context per operation, or a key thread that creates contexts
for the others.
