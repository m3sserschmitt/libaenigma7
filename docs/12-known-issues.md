# 12. Known issues and technical debt

**Abstract.** This chapter collects the open problems, limitations and planned improvements that the
other chapters mention. Each entry states what the matter is, what it causes and what could be done
about it, and points to the chapter with the details. The entries are grouped by kind: defects kept
for compatibility, limits of the formats, limits in operation, and technical debt. The chapter is a
working list for contributors.

## 12.1 How to read this chapter

Every entry has an identifier, so that it can be named in discussions and commits. The letter shows
the group: `D` for defects, `P` for limits of the formats and algorithms, `O` for operation and `T`
for technical debt. The entries describe the code at the time of writing. An entry should be removed
when the matter is settled, and its number is not used again.

## 12.2 Defects kept for compatibility

These functions have unsafe behaviour that cannot be fixed without changing their arguments. Each
has a safe replacement; the old function stays until the next major version (Section 11.1).

**Table 12.1:** Defects kept for compatibility.

| ID | Matter | Effect | Possible change | Chapter |
|---|---|---|---|---|
| D1 | `UnsealOnion` trusts the onion's length prefix. | A truncated onion, or one with a forged prefix, is read past the end of its buffer. | Use `UnsealOnionEx`; remove `UnsealOnion` in the next major version. | 7, 11 |
| D2 | `ReadKernelKey` assumes a 257-byte buffer. | A smaller buffer is overrun when the key, with its zero byte, does not fit in it. | Use `ReadKernelKeyEx`; remove `ReadKernelKey` in the next major version. | 9, 11 |

## 12.3 Limits of the formats and algorithms

**Table 12.2:** Limits of the formats and algorithms.

| ID | Matter | Effect | Possible change | Chapter |
|---|---|---|---|---|
| P1 | Key wrapping and signatures use PKCS #1 v1.5 padding, OpenSSL's default. | Older and weaker than OAEP and PSS; PKCS #1 v1.5 decryption is open to padding-oracle attacks where failures can be observed. | OAEP and PSS, in a new major version and a new protocol version. | 5, 6, 10 |
| P2 | Each onion layer adds a fixed number of bytes. | The size of an onion shows how many layers are left. | Padding to a common size, decided by the protocol. | 7, 10 |
| P3 | Envelopes use the recipient's long-term RSA key. | No forward secrecy. | Ephemeral key agreement, in a new protocol version. | 5, 10 |
| P4 | The 2-byte length prefix limits an onion layer to 65 535 bytes. | Large payloads cannot be sent as one onion. | A larger prefix, in a new protocol version. | 7 |
| P5 | A symmetric key is passed without a length. | The library reads 32 bytes, whatever the caller passed. | An `Ex` form that takes the key length. | 4 |
| P6 | Only RSA keys are supported, but the key type is not checked. | A key of another type is accepted when a context is created; envelopes then fail, signatures do not match the size helpers and mostly fail verification, and the size helpers return meaningless values. | Reject keys that are not RSA when a context is created. | 5, 6, 10 |
| P7 | An explicit passphrase goes to OpenSSL's default callback, which holds 1 024 bytes. | A longer passphrase makes a traditional PEM key fail to load, and opens a PKCS #8 key with its first 1 024 bytes only. | Pass the passphrase through the library's own callback, which rejects what does not fit. | 5, 10 |

## 12.4 Operation

**Table 12.3:** Limits in operation.

| ID | Matter | Effect | Possible change | Chapter |
|---|---|---|---|---|
| O1 | Thread and persistent master passphrases with the same name can be found, and removed, through each other once the persistent keyring is linked into a thread's keyring. | A thread search can return a persistent key; a thread remove can remove it for every process of the user. | Enforce one kind of storage per process, in a future major version. Until then, documented. | 8 |
| O2 | Persistent master passphrases with the same name are one shared key, and the default name is the same for every application. | Threads, processes and applications of the same user that use the same name overwrite or remove each other's persistent passphrase. | Give each passphrase its own name. | 8 |
| O3 | Persistent master passphrases can be read by every process of the same Linux user. | Other code running as that user can read the passphrase. | Documented; use thread storage or a dedicated user. | 8, 10 |
| O4 | The kernel's key quota allows about 98 threads of one user to hold a thread passphrase. | Further `Create...` calls fail. | Raise `/proc/sys/kernel/keys/maxkeys` and `maxbytes`, or use fewer threads with passphrases. | 8 |
| O5 | All failures return the same value, without a reason. | Failures are hard to diagnose. | An optional error code per thread, for diagnostics only. | 2, 8 |
| O6 | Some container runtimes, Docker's default among them, block the keyring system calls. | All master passphrase functions fail in such containers. | Documented; allow `add_key` and `keyctl`, or pass the passphrase explicitly. | 8 |
| O7 | Android has no master passphrase. | Encrypted private keys need an explicit passphrase there. | None planned. | 8 |

## 12.5 Technical debt

**Table 12.4:** Technical debt.

| ID | Matter | Effect | Possible change | Chapter |
|---|---|---|---|---|
| T1 | `SearchPersistentKernelKey` checks `keyId < 0` twice. | None; dead code. | Remove the second check. | 9 |
| T2 | `Aenigma.hh` is a C++ header (references, default arguments). | C callers must declare the functions themselves. | A separate C header with pointer parameters. | 2 |
| T4 | `ONION_LENGTH_BYTES` is kept as an alias of `ONION_HEADER_SIZE`. | Two names for one value. | Remove the alias in 8.0. | 11 |

## 12.6 Summary

Two old functions, `UnsealOnion` and `ReadKernelKey`, keep unsafe behaviour for compatibility and
have safe `Ex` replacements. The formats use PKCS #1 v1.5 padding, have no forward secrecy and do not
hide onion sizes; these need a new protocol version. In operation, the master passphrase has pitfalls
around shared names, the persistent keyring and the kernel quota. The remaining debt is small.
