# 1. Introduction

**Abstract.** This chapter explains what `libaenigma` is and why it exists. It describes the
services the library offers, the applications that use it and the goals that shaped its interface.
It then lists the platforms it runs on, the scope of this document and the terms it uses.

## 1.1 Background and motivation

Aenigma is a federated messaging system. Messages travel through a network of independently run
servers (*nodes*), wrapped in several layers of encryption, one for each node on their path. Each
node removes only its own layer, and learns only where to pass the rest on. The users' apps
(*clients*) build these layered messages, called *onions*, and read the messages they receive.

Nodes and clients must agree exactly on how data is encrypted, signed and laid out, byte for byte.
They are written in different languages: the node in C#, the client for Android. `libaenigma`
holds all of this cryptography in one native library with a C interface, so that every program of
the project uses the same code and the same formats. The library is built on OpenSSL 3.

## 1.2 Services provided by the library

**Table 1.1:** Services of the library.

| Service | What it does | Chapter |
|---|---|---|
| Symmetric encryption | Encrypts and decrypts data with a 32-byte key, with AES-256-GCM. | 4 |
| Asymmetric encryption | Encrypts data for the owner of an RSA public key (an *envelope*), and decrypts it with the private key. | 5 |
| Signatures | Signs data with an RSA private key and checks the signature with the public key. | 6 |
| Onion routing | Wraps data in layers of envelopes, each carrying the address of the next stop, and removes one layer. | 7 |
| Master passphrase | Keeps the passphrase of an encrypted private key in the Linux kernel keyring, so the caller does not have to hold it. | 8 |
| Kernel keys | Low-level access to the Linux kernel keyring, used by the master passphrase. | 9 |
| Size helpers | Compute the size of each output in advance, so callers can check input before passing it on. | 4 to 7 |

## 1.3 Users of the library

**Table 1.2:** Applications that use the library.

| Caller | How it calls the library | What it uses |
|---|---|---|
| Aenigma node | From C#, through `[LibraryImport]` declarations of the C functions, on Linux `amd64` and `arm64` | Envelope decryption, signatures, removing onion layers, size helpers, the master passphrase |
| Aenigma Android client | Through its own bindings, on the four Android processor types | Building onions, removing the last layer, signatures |
| The test programs of this repository | From C++ (Chapter 13) | Everything |

The interface is designed for callers that are not written in C++: no exception crosses it, every
buffer it returns has a clear owner, and every failure is reported with a plain value (Chapter 2).

## 1.4 Design goals

- **G1: One implementation.** Every program of the project encrypts, signs and builds onions with
  the same code, so their formats cannot drift apart.
- **G2: A small, stable C interface.** The interface uses only C types and plain functions, except
  `RunEx`, which returns a C++ object for C++ callers. Within a major version, new versions only add
  functions, and existing functions change only to reject invalid input or fix a defect (Chapter 11).
  The C++ classes behind the interface are internal.
- **G4: Secrets do not linger.** Keys, plaintext and passphrases are overwritten before their
  memory is freed.
- **G5: Usable from many threads.** Different threads can use different keys and passphrases at
  the same time (Chapter 3).

## 1.5 Platforms

**Table 1.3:** Supported platforms.

| Platform | Built by | Features |
|---|---|---|
| Linux `amd64` | `build.sh` | All |
| Linux `arm64` | `build-arm64.sh` (cross-compiled) | All |
| Android `arm64-v8a`, `armeabi-v7a`, `x86`, `x86_64` | `build-openssl-android.sh`, then `build-android.sh` | All except the master passphrase and kernel keys (Chapters 8 and 9) |

On Linux the library is built twice: as the shared library `libaenigma.so` and as the static
library `libaenigma7.a`. [`README.md`](../README.md) lists the packages each build needs.

The build installs nothing and makes no `pkg-config` file. A program that uses the library:

- adds the repository's `include` directory to its include path and includes
  `cryptography/Aenigma.hh`, which pulls in the other headers of `include/cryptography`;
- compiles as C++17 or later, if it includes the headers from C++;
- links `libaenigma.so`, or links `libaenigma7.a` together with OpenSSL's `libcrypto`,
  `libkeyutils` and the threads library;
- on Android, ships `libaenigma.so`, the `libcrypto.so` built by `build-openssl-android.sh` and the
  NDK's `libc++_shared.so`, and targets API level 26 or later.

## 1.6 Scope and organization of this document

This document describes the library in this repository: the public headers under
`include/cryptography`, the sources under `src/cryptography` and the tests under `tests`. It
describes the callers only as far as they show how the library is meant to be used.

Chapter 2 describes how the library is built inside and the rules that apply to every function.
Chapter 3 describes what may run on several threads at once. Chapters 4 to 9 each describe one
feature: its functions, its data formats and how it fails. Chapter 10 puts the security
properties together, Chapter 11 lists what changed between versions and how to move to the newer
functions, Chapter 12 lists the known issues and Chapter 13 explains how to build, test and change
the library.

## 1.7 Terminology

**Table 1.4:** Terms used in this document.

| Term | Meaning |
|---|---|
| Address | The SHA-256 hash of a public key. As text it is 64 hexadecimal characters; inside an onion it is stored as its 32 raw bytes. |
| Caller | The application that calls the library. |
| Context | A native object that holds one key and is set up for one operation: encrypting, decrypting, signing or checking signatures (Chapter 2). |
| Envelope | Data encrypted for the owner of an RSA public key: a random AES key wrapped with RSA, followed by the data encrypted with that key (Chapter 5). |
| Kernel keyring | Storage for small secrets in the memory of the Linux kernel. |
| Master passphrase | The passphrase the library uses to decrypt a private key when the caller gives none (Chapter 8). |
| Onion | Data wrapped in several layers of envelopes, one for each stop on its path (Chapter 7). |
| Onion layer | One envelope of an onion, with a 2-byte length in front of it. |
| PEM | The text form of a key, between `-----BEGIN ...-----` and `-----END ...-----` lines. |
| Persistent keyring | A keyring that belongs to a Linux user, not to a process, and survives the process (Chapter 8). |
| Signed data | Data followed by its signature (Chapter 6). |
| Tag | The 16-byte value that AES-GCM adds to check that the data was not changed. |
| Thread keyring | A keyring that belongs to one thread and disappears with it (Chapter 8). |

## 1.8 Summary

`libaenigma` holds the cryptography of the Aenigma project in one native library with a C
interface, built on OpenSSL 3. It encrypts with AES-256-GCM and RSA envelopes, signs with RSA and
SHA-256, builds and removes onion layers, and keeps the passphrase of private keys in the Linux
kernel keyring. The node calls it from C# and the Android client through its own bindings. The
interface is small, safe with untrusted input, keeps no secret longer than needed, and works with
many threads. The following chapters describe each part.
