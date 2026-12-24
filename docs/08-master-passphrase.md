# 8. The master passphrase

**Abstract.** A private key stored on disk is usually encrypted with a passphrase, which the caller
must supply every time the key is loaded. This chapter describes the master passphrase: a passphrase
kept in the Linux kernel keyring, which the library reads by itself whenever it loads a key without
an explicit passphrase. It explains the two kinds of storage, thread and persistent, the functions
that create, find and remove the passphrase, and how the passphrase belongs to a thread. It ends
with the limits and pitfalls that callers must know. The feature exists on Linux only.

## 8.1 Overview

The master passphrase spares the caller from keeping the passphrase in its own memory or
configuration. Listing 8.1 shows how it is used.

**Listing 8.1:** Steps for using the master passphrase.

```text
1. store the passphrase once:         Create[Named][Persistent]MasterPassphrase
   or find one stored earlier:        Search[Named][Persistent]MasterPassphrase
2. load private keys without one:     CreateAsymmetricDecryptionContext(key, nullptr)
                                      CreateSignatureContext(key, nullptr), ...
   OpenSSL asks for the passphrase; the library reads it from the keyring, hands it over and
   wipes its own copy
3. remove it when the key must be locked again:   RemoveMasterPassphrase (the current one, of
                                                  either kind), RemoveNamed[Persistent]MasterPassphrase
```

The passphrase is a kernel key of type `user`, whose description is the passphrase's *name*. It is
stored with permissions that allow only its possessor to view, read, change, search it and set its
attributes. The library reads it only while it loads a key (Chapter 2).

## 8.2 Thread and persistent storage

**Table 8.1:** The two kinds of storage.

| | Thread | Persistent |
|---|---|---|
| Functions | `CreateMasterPassphrase`, `SearchMasterPassphrase`, and their `Named` forms | The same with `Persistent` in the name |
| Keyring | The calling thread's keyring | The persistent keyring of the Linux user, linked into the calling thread's keyring |
| Lives until | The thread ends, or the key is removed | About 3 days after its last use, or the key is removed; it survives the process and the user's logouts |
| Visible to | The thread that created it | Every thread of every process of the same Linux user |
| Fits | A service that receives the passphrase when it starts | A passphrase entered once and reused by later runs |

The 3-day limit is the kernel's default for persistent keyrings
(`/proc/sys/kernel/keys/persistent_keyring_expiry`, 259 200 seconds). Every persistent create or
search starts the period again.

The node offers both, as its `Ephemeral` (thread) and `Persistent` modes. With the persistent mode a
restarted node unlocks itself; with the thread mode the operator must enter the passphrase after
every restart.

## 8.3 Functions

The `Create` and `Search` functions return a key handle (`>= 0`) on success and `-1` on failure;
`SetMasterPassphraseName` and the `Remove` functions return `true` or `false`.

### 8.3.1 Functions with the default name

These functions use a name shared by the whole process: `aenigma_master_passphrase`, or the name set
with `SetMasterPassphraseName`. `GetMasterPassphraseDefaultName()` returns the first, and
`GetMasterPassphraseName` the name currently set (both 7.2).

**Table 8.2:** Functions with the default name.

| Function | Purpose |
|---|---|
| `SetMasterPassphraseName(name)` | Changes the default name for every thread; the next `Create...` or `Search...` uses it, but no thread's current passphrase changes |
| `GetMasterPassphraseName(name, capacity)` | Copies the name currently set, with a terminating zero byte, into `name`, and returns its length; `-1` if `name` is `nullptr` or the name and its zero byte do not fit in `capacity` bytes, in which case nothing is written. `GetMasterPassphraseMaxNameSize() + 1` bytes always suffice (7.2) |
| `CreateMasterPassphrase(passphrase)` | Stores `passphrase` in the thread keyring |
| `CreatePersistentMasterPassphrase(passphrase)` | Stores `passphrase` in the persistent keyring |
| `SearchMasterPassphrase()` | Finds the passphrase from the thread keyring |
| `SearchPersistentMasterPassphrase()` | Finds the passphrase in the persistent keyring |
| `RemoveMasterPassphrase()` | Removes the calling thread's current master passphrase (Section 8.4) |

The name is copied, not returned as a pointer, because another thread may change it at any moment.
The copy is the name at the time of the call: in a process where several threads set the name, it
may already have changed when the caller reads it. It says which name the next `Create...` or
`Search...` would use, not which key the calling thread holds; a thread that used a named function
can hold a key with another name.

### 8.3.2 Named functions

The named functions (7.2) take the name in each call. They neither read nor change the default name.

**Table 8.3:** Named functions.

| Function | Purpose |
|---|---|
| `CreateNamedMasterPassphrase(name, passphrase)` | Stores `passphrase` under `name` in the thread keyring |
| `CreateNamedPersistentMasterPassphrase(name, passphrase)` | Stores `passphrase` under `name` in the persistent keyring |
| `SearchNamedMasterPassphrase(name)` | Finds `name` from the thread keyring |
| `SearchNamedPersistentMasterPassphrase(name)` | Finds `name` in the persistent keyring |
| `RemoveNamedMasterPassphrase(name)` | Removes the key that `SearchNamedMasterPassphrase(name)` would find |
| `RemoveNamedPersistentMasterPassphrase(name)` | Removes the key that `SearchNamedPersistentMasterPassphrase(name)` would find |

They let different threads, or different applications of the same user, keep different
passphrases without racing on the shared default name.

### 8.3.3 Limits on names and passphrases

**Table 8.4:** Limits.

| Value | Limit |
|---|---|
| Name | 1 to 1 024 bytes (`GetMasterPassphraseMaxNameSize()`) |
| Passphrase | 1 to 256 bytes (`GetKernelKeyMaxSize()`) |

Both are C strings: the first zero byte ends them. Longer values are rejected, never shortened,
because a shortened passphrase would never match the key file. A caller that takes passphrases from
users should check these limits first and refuse a passphrase that contains a zero byte.

## 8.4 The thread's current master passphrase

Each thread has at most one *current* master passphrase: the one used when it loads a key with a
`nullptr` passphrase. The library keeps its handle in a `thread_local` variable.

**Table 8.5:** How each function affects the current master passphrase.

| Call | Effect on the calling thread |
|---|---|
| Successful `Create...` or `Search...`, named or not | The key it returns becomes current. |
| Failed `Create...` or `Search...` | The current one is kept. |
| `RemoveMasterPassphrase()` | The current one is removed; the thread has none. |
| `RemoveNamed...(name)` | The key with that name is removed, without becoming current first; if it was current, the thread has none. |
| `SetMasterPassphraseName(name)` | None; the current one stays until the next `Create...` or `Search...`. |
| Any call on another thread | Does not change which key this thread uses. |
| Another thread or process creates or removes a **persistent** key with the same name | The key this thread uses is changed or removed with it (Section 8.6.1). |

A thread can switch between several stored passphrases by searching for each in turn. Contexts that
already exist are not affected, because the passphrase is used only while a context is created.

**Listing 8.2:** Loading two keys with different passphrases on one thread.

```c++
SearchNamedPersistentMasterPassphrase("service-a");
CryptoContext *a = CreateAsymmetricDecryptionContext(privateKeyA);

SearchNamedPersistentMasterPassphrase("service-b");
CryptoContext *b = CreateAsymmetricDecryptionContext(privateKeyB);
```

Each thread that loads keys this way must create or search the passphrase itself (Section 3.3).

## 8.5 Usage

**Listing 8.3:** A service that receives the passphrase at start-up and keeps it for one thread.

```c++
// on the thread that will load the key
if (CreateNamedMasterPassphrase("my-service", passphraseFromOperator) < 0)
{
    // no keyring available, or the passphrase is too long
}
CryptoContext *ctx = CreateAsymmetricDecryptionContextFromFile("/etc/my-service/private.pem", nullptr);
```

**Listing 8.4:** A program that asks for the passphrase only when no earlier run left one.

```c++
if (SearchNamedPersistentMasterPassphrase("my-tool") < 0)
{
    CreateNamedPersistentMasterPassphrase("my-tool", AskUserForPassphrase());
}
CryptoContext *ctx = CreateSignatureContextFromFile(keyPath, nullptr);
```

Creating a passphrase with a name that already exists in the same keyring replaces the stored value
(the kernel updates the key instead of adding a second one). For a persistent key, the new value
applies to every thread and process that uses that key (Section 8.6.1).

## 8.6 Limits and pitfalls

### 8.6.1 Persistent keys with the same name are shared

A thread's handle only tells which kernel key it uses; the passphrase itself is stored in that key.
A thread key belongs to one thread, so two threads that use the same name have two different keys.
A persistent key, however, is one key for every thread and every process of the Linux user. All of
them that use the same name share it:

- `Create...Persistent...` with a name that already exists updates the shared key in place and
  returns the same handle. Every thread that uses the key reads the new value from then on.
- `Remove...` of a shared key removes it for all of them. Their handles then point to no key, and
  loading a private key with a `nullptr` passphrase fails until they create or search again.

**Listing 8.5:** One thread changing and then removing the passphrase another thread uses.

```text
thread A:  CreateNamedPersistentMasterPassphrase("svc", "passA")   -> handle h
thread B:  CreateNamedPersistentMasterPassphrase("svc", "passB")   -> handle h (same key, new value)
thread A:  CreateAsymmetricDecryptionContext(keyA, nullptr)        -> reads "passB": fails
thread C:  RemoveNamedPersistentMasterPassphrase("svc")            -> key h removed
thread A:  CreateAsymmetricDecryptionContext(keyA, nullptr)        -> no key: fails
```

Contexts that already exist are not affected, because the passphrase is read only while a context
is created.

Sharing is intended when all users of a name hold the same passphrase, for example worker threads
that search for one persistent passphrase. It is a problem when they do not:

- Every application that keeps the default name uses the same persistent key,
  `aenigma_master_passphrase`, so two applications of the same Linux user read and overwrite each
  other's passphrase.
- Threads or processes that use the named functions with the same name share the key in the same
  way.

Give each passphrase its own name, and remove a shared persistent key only when no thread or
process needs it any more.

### 8.6.2 Persistent passphrases are readable by the user's other processes

Any process that runs as the same Linux user can find a persistent passphrase and read it, for
example with `keyctl`. A persistent passphrase protects the key file against someone who reads the
disk, not against other code running as that user. Where that matters, use thread storage or run the
application under its own Linux user.

Processes of other users cannot reach it, with one exception: the kernel lets a process with the
`CAP_SETUID` capability, normally one running as `root`, get any user's persistent keyring and read
the keys in it.

### 8.6.3 Thread and persistent keys can find each other

Once a thread has created or searched a persistent passphrase, the persistent keyring is linked into
that thread's keyring. From then on, searches from the thread keyring also look into the persistent
keyring:

- `SearchMasterPassphrase` can return a persistent key with the same name;
- `RemoveMasterPassphrase` and `RemoveNamedMasterPassphrase` can then remove that persistent key,
  for every process of the user.

A process should use one kind of storage only, or give the two kinds different names. A future
major version may enforce one kind per process (Chapter 12).

### 8.6.4 Quota

The kernel limits each Linux user except `root` to 200 keys and 20 000 bytes of keys by default
(`/proc/sys/kernel/keys/maxkeys` and `maxbytes`). Each thread with a thread passphrase uses two
keys: its keyring and the passphrase. Every `Create...` and `Search...` call, of either kind,
creates the calling thread's keyring if it has none, so a thread that only searches also uses one
key. In practice, about 98 threads of one user can hold a thread passphrase at the same time; after
that, `Create...` returns `-1`.

### 8.6.5 Every failure looks the same

`-1` or `false` covers every cause: an invalid name or passphrase, a missing key, a full quota, or a
kernel that refuses keyring access. While debugging:

- A **thread** passphrase can only be checked from the thread that holds it, for example by checking
  that `Search...` returns a handle `>= 0`. No tool can see it from outside: only that thread
  possesses the key, and the key is readable only by its possessor. `keyctl show @t` shows the thread
  keyring of the `keyctl` process itself, not that of another program.
- **Persistent** passphrases are listed with:

  ```bash
  keyctl session - sh -c 'keyctl get_persistent @s >/dev/null && keyctl show @s'
  ```

  `keyctl get_persistent` links the persistent keyring into a keyring of the caller, which makes the
  caller a possessor and lets it list the keys. The command does this in a new, temporary session
  keyring, which disappears when the command ends. Run in a login shell, `keyctl get_persistent @s`
  would leave the link in that shell's session keyring; and `keyctl get_persistent @p` alone does not
  help, because the link disappears with that one `keyctl` process.

### 8.6.6 Threads, processes and containers

- Thread keys disappear when the thread ends.
- A child created by `fork` does not inherit the parent thread's keyring. It must create or search
  the passphrase again; persistent keys can still be found.
- Some container runtimes block the `add_key` and `keyctl` system calls; Docker's default seccomp
  profile does. There, every master passphrase function fails, and keys must be loaded with an
  explicit passphrase, or the container's profile must allow those calls.

## 8.7 Android

Android has no master passphrase. The functions of this chapter are not compiled for it, and a key
loaded with a `nullptr` passphrase must be unencrypted.

## 8.8 Summary

The master passphrase keeps the passphrase of private keys in the Linux kernel keyring, and the
library reads it whenever a key is loaded with a `nullptr` passphrase. It is stored either in the
calling thread's keyring, where it lasts as long as the thread, or in the user's persistent keyring,
where it lasts about three days after its last use and is visible to all the user's processes. Each
thread has its own current master passphrase, set by every successful create or search. The named
functions give each passphrase its own name and avoid the shared default name. Callers should give
every application its own name, keep a process to one kind of storage, and stay within the kernel's
quota.
