# 13. Contributor guide

**Abstract.** This chapter is the starting point for anyone who wants to change the library. It lists
what must be installed, how to build for each platform and which build options exist. It describes
the automated tests, how they are laid out and run, and the checks that run on every push. It states
the rules that every change must follow and points to the chapter that explains each rule. It ends
with a checklist for a change and with how to keep this documentation up to date.

## 13.1 Before you start

**Table 13.1:** Tools needed for each kind of work.

| Work | Needed |
|---|---|
| Building and testing on Linux | `gcc`/`g++` or `clang`, `cmake` 3.22 or later, `make`, `libssl-dev` (OpenSSL 3), `libkeyutils-dev` |
| Building for `arm64` | `gcc-aarch64-linux-gnu`, `g++-aarch64-linux-gnu`, and `libssl-dev:arm64`, `libkeyutils-dev:arm64` |
| Building for Android | The Android NDK, with `ANDROID_NDK_ROOT` set and its LLVM toolchain on `PATH`; `git`, `perl` and `make` for building OpenSSL |
| Building the PDF of this documentation | `pandoc` 2.17 or later, `weasyprint`, `python3` (see `docs/README.md`) |

[`README.md`](../README.md) gives the commands to install them.

## 13.2 Building

**Table 13.2:** Build scripts.

| Script | Result |
|---|---|
| `build.sh` | Release build for the current machine, in `build/` |
| `build-arm64.sh` | Release build for Linux `arm64`, in `build-arm64/` |
| `build-openssl-android.sh` | OpenSSL for the four Android processor types, in `openssl-android/` |
| `build-android.sh` | The library for the four Android processor types, in `build-android-*/` |

On Linux, each build makes `libaenigma.so` (with the `soname` `libaenigma.so.7`), the static
library `libaenigma7.a` and the two test programs. The Android builds make only the shared library.

**Table 13.3:** CMake options.

| Option | Effect |
|---|---|
| `LIBAENIGMA_ENABLE_SANITIZERS` | Builds with AddressSanitizer and UndefinedBehaviorSanitizer |
| `LIBAENIGMA_ENABLE_TSAN` | Builds with ThreadSanitizer; cannot be combined with the option above |
| `CMAKE_CXX_FLAGS=-Werror` | Turns warnings into errors, as the continuous integration does |

The code is built as C++17 with `-Wall -Wextra`.

## 13.3 Tests

### 13.3.1 Running the tests

**Listing 13.1:** Running the tests.

```bash
tests/run.sh               # Debug build in build/, replacing a Release build made there by build.sh
tests/run.sh --sanitize    # with ASan and UBSan, in build-sanitize/
tests/run.sh --tsan        # with ThreadSanitizer, in build-tsan/

# one test program, only the tests whose name contains one of the words
build/aenigma_test Onion MasterPassphrase
build/aenigma_test --list
```

Tests that need a kernel keyring are skipped when none is available, for example in some
containers. Set `LIBAENIGMA_TEST_REQUIRE_KEYRING=1` to make them fail instead; the continuous
integration does this.

### 13.3.2 Layout

The tests use a small framework of their own (`tests/TestFramework.hh`, `tests/TestMain.cc`).
Each test runs in its own child process, so a crash or a sanitizer report fails only that test. A
test that runs longer than 60 seconds fails. A skipped test exits with code 77. The child ends with
`exit`, not `_exit`, so in the `LIBAENIGMA_ENABLE_SANITIZERS` build LeakSanitizer checks every test at
the end of its own process, and a leak fails the test that caused it.

**Table 13.4:** Test programs and files.

| Program | File | Covers |
|---|---|---|
| `aenigma_test` | `ApiTests.cc` | Context creation, argument checks, size helpers, the version function, no passphrase prompt |
| | `SymmetricTests.cc` | Chapter 4 |
| | `AsymmetricTests.cc` | Chapter 5, including keys from files and passphrases |
| | `SignatureTests.cc` | Chapter 6 |
| | `OnionTests.cc` | Chapter 7, including truncated, forged and padded onions |
| | `MasterPassphraseTests.cc` | Chapter 8, including threads and named passphrases |
| | `KernelKeysTests.cc` | Chapter 9: `ReadKernelKeyEx` and `ReadKernelKey`; the other kernel key functions are tested through `MasterPassphraseTests.cc` |
| | `ConcurrencyTests.cc` | Chapter 3: eight threads with their own contexts and master passphrases, on three shared RSA key pairs |
| `aenigma_alloc_test` | `AllocationFailureTests.cc` | Allocation failures, by C++ `new` and by OpenSSL's context functions, return failure values; leaks are checked by LeakSanitizer in the sanitizer build |
| | `MemoryWipeTests.cc` | Secrets are wiped before their memory is freed |

`tests/TestData.hh` holds fixed keys; `tests/private.pem` is the matching encrypted private key, with
the passphrase `12345678`. `tests/TestKeys.hh` re-encrypts these keys under other passphrases, and
can generate new key pairs for the few tests that need them (slowly).

### 13.3.3 Allocation and wipe tests

`aenigma_alloc_test` replaces the global C++ `new` and `delete` with its own
(`tests/InstrumentedAllocator.cc`). Because the library uses the same functions, the tests can:

- make a chosen allocation fail, and check that the call returns its failure value, that no
  exception escapes, and that the context still works afterwards;
- look at every block freed with `delete`, and count those that still contain a secret.

It also replaces OpenSSL's `EVP_CIPHER_CTX_new` and `EVP_MD_CTX_new` (`tests/FailingOpenSslContexts.cc`)
to make them fail on request. OpenSSL's own allocations use `malloc` and are not affected.

The instrumented allocator does not track outstanding allocations, so it cannot see a leak by
itself. Leaks after a failed allocation are found by LeakSanitizer, which is built in only with
`LIBAENIGMA_ENABLE_SANITIZERS`: locally with `tests/run.sh --sanitize`, and in the continuous
integration on every push. A plain or ThreadSanitizer run does not check for leaks.

## 13.4 Continuous integration

The workflow `.github/workflows/ci.yml` runs on every push, and can be started by hand. It builds with
`-Werror` and runs all tests, with keyring tests required.

**Table 13.5:** Jobs of the continuous integration.

| Job | Compiler | Build |
|---|---|---|
| GCC Release (Ubuntu 22.04) | GCC | Release |
| GCC Release (Ubuntu 24.04) | GCC | Release |
| Clang Release (Ubuntu 24.04) | Clang | Release |
| ASan + UBSan (Ubuntu 24.04) | GCC | Debug, `LIBAENIGMA_ENABLE_SANITIZERS` |
| TSan (Ubuntu 24.04) | GCC | Debug, `LIBAENIGMA_ENABLE_TSAN` |

## 13.5 Rules for changes

**Table 13.6:** Rules that every change must follow.

| Rule | Why | Chapter |
|---|---|---|
| No exception leaves an `extern "C"` function: every function that can allocate or call code that throws catches all exceptions and returns its failure value. | An exception in a C, Java or C# caller is undefined behaviour. | 2 |
| Failures are `nullptr`, `-1` or `false`, and output lengths are set to `-1`. Size helpers return a negative value (`0` when unsigned) and never wrap around. | Callers check one value; untrusted lengths cannot be made to look valid. | 2 |
| Every length from the caller or the network is checked before memory is read. | Hostile input must not read outside a buffer. | 7, 10 |
| Values over a limit are rejected, never shortened. | Shortened data silently means something else. | 7, 8 |
| Every buffer that can hold a secret is wiped with `SecureWipe` before it is freed. | Secrets must not stay in freed memory. | 2 |
| The library never prompts for a passphrase. | Services would hang. | 2 |
| State shared by threads is guarded; per-thread state is `thread_local`. | Different threads use different keys and passphrases. | 3 |
| Within a major version, functions are only added. An unsafe function gets an `Ex` replacement next to it and is not removed. | Programs built against 7.0 must keep running. | 11 |
| Every change comes with a test that fails without it. | Fixes stay fixed. | 13 |

## 13.6 Versions

The version is set in `CMakeLists.txt` (`project(libaenigma VERSION x.y.z)`). The `soname` follows
the major version only. Raise the minor version when functions are added, and the patch version for
fixes only. A new major version is needed to remove or change a function; Chapter 12 lists the
changes waiting for one.

## 13.7 Checklist for a change

1. Build with `-Werror`, and run the tests in the three builds: plain, `--sanitize` and `--tsan`.
   The `--sanitize` run is the only one that finds leaks.
2. Run the tests with `LIBAENIGMA_TEST_REQUIRE_KEYRING=1` on a machine with keyrings.
3. Add a test that fails without the change.
4. Check that no test leaves keys behind in the persistent keyring:
   `keyctl session - sh -c 'keyctl get_persistent @s >/dev/null && keyctl show @s'` (Section 8.6.5).
5. Update the comment in the public header and the chapter that describes the function.
6. For a new function, add it to Chapter 11; for a new limitation, add it to Chapter 12.

## 13.8 Keeping this documentation up to date

Each chapter describes one subject, and the public headers `Aenigma.hh` and `KernelKeys.hh` describe
the functions briefly. When a function changes, update both. Data layouts are given once, in the
chapter of their feature, and other chapters refer to them by listing number. When a known issue is
settled, remove its entry from Chapter 12 without reusing its number, and describe the change in
Chapter 11.

## 13.9 Summary

The library is built with CMake for Linux, `arm64` and Android, with optional sanitizer builds. Two
test programs run each test in its own process; one of them also checks allocation failures and
memory wiping. The continuous integration builds with two compilers and three sanitizers and
requires keyring tests. Every change keeps the interface's rules: no exceptions, plain failure
values, checked lengths, wiped secrets, no prompts, thread safety and compatibility within a major
version.
