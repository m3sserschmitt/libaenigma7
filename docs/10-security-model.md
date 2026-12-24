# 10. Security model

**Abstract.** The earlier chapters describe the security mechanisms of the library one by one. This
chapter puts them together. It states what the library protects, what it assumes about the
environment and its callers, and which mechanism provides each property. It then names the
properties the library does not provide, and ends with the duties of a caller. Open problems are
listed in Chapter 12.

## 10.1 What is protected

**Table 10.1:** Protected goods.

| Good | Meaning |
|---|---|
| Confidentiality of data | Only the holder of the symmetric key, or of the matching private key, can read encrypted data. |
| Integrity of data | Changed ciphertext, envelopes and signed data are detected and rejected. |
| Authenticity of signed data | Only the holder of a private key can produce data that checks with its public key. |
| Path of an onion | Each stop learns only the next address, not the whole path. Only the stop that removes the innermost layer sees the plaintext; a sender who wants to hide it from that stop adds a layer for the recipient (Section 7.4). |
| Secrets in memory | Keys, plaintext and passphrases do not stay in freed memory. |
| The caller's process | Malformed or hostile input cannot make the library read or write outside its buffers, crash or leak, except through `UnsealOnion` and `ReadKernelKey`, which are kept for compatibility (D1, D2); their `Ex` forms have no such exception. |

## 10.2 Assumptions

**Table 10.2:** What the library assumes.

| Party | Assumption |
|---|---|
| OpenSSL | Its algorithms and random generator are correct and secure. The library adds no algorithm of its own. |
| Linux kernel | It keeps keyring contents from users who may not read them. |
| The caller | Keeps its private key files and symmetric keys secret, checks that a public key belongs to whom it claims, and follows the rules of Chapters 2 and 3. |
| Other processes of the same Linux user | Trusted, as far as persistent master passphrases are concerned (Section 8.6.2). |
| The network | Hostile: every byte received may have been changed, cut short or forged. |

## 10.3 Mechanisms

**Table 10.3:** Mechanisms and the property each provides.

| Mechanism | Property | Chapter |
|---|---|---|
| AES-256-GCM with a fresh random IV for every message | Confidentiality and integrity; a repeated nonce is negligible below about 2^32 messages per key | 4 |
| RSA-wrapped random AES key (envelope) | Only the private key holder can read | 5 |
| RSA signature over SHA-256 | Authenticity and integrity of signed data | 6 |
| Unchecked plaintext wiped on a failed tag check | Changed data never reaches the caller | 4, 5 |
| Length checks before reading (short ciphertext, envelopes, signed data; `UnsealOnionEx`) | No read outside the buffer | 4 to 7 |
| Strict address parser | No address is read from malformed text | 7 |
| Limits rejected, never truncated (onion layers, master passphrases, names, inputs over `INT_MAX`) | No silent change of data; explicit passphrases over 1 024 bytes are the exception (P7) | 5, 7, 8 |
| `OPENSSL_cleanse` before every free of a secret | Secrets do not stay in freed memory | 2 |
| No exception across the interface; allocation failures handled | No crash or undefined behaviour in callers | 2 |
| Passphrase callback that never prompts | No hidden wait on a terminal in a service | 2, 8 |
| Passphrase in the kernel keyring, with possessor permissions | The passphrase is not kept in the caller's memory or files | 8 |
| Per-thread master passphrase handle; mutex on the shared name | Threads cannot change which passphrase another thread uses; persistent passphrases with the same name are still shared (Section 8.6.1) | 3, 8 |

## 10.4 What is not provided

- **Forward secrecy.** Envelopes are encrypted directly to a long-term RSA key. Whoever obtains a
  private key later can open every envelope ever made for it.
- **Modern RSA padding.** Key wrapping and signatures use PKCS #1 v1.5, OpenSSL's default, instead of
  OAEP and PSS (Chapter 12).
- **Hiding the size of onions.** Each layer adds a fixed number of bytes, so the size of an onion
  shows how many layers are left. The library does not pad onions.
- **Replay protection.** The same envelope, onion or signed data is accepted any number of times.
  Callers that care must add a nonce or a time and check it.
- **Key validation.** The library does not check who a public key belongs to, that a key is an RSA
  key, or that an RSA key is large enough. The caller chooses and checks keys.
- **Protection of persistent passphrases from the same Linux user** (Section 8.6.2).
- **Side-channel resistance beyond OpenSSL's.** Timing and cache behaviour are those of OpenSSL.

## 10.5 Duties of callers

1. Keep private key files readable only by the account that needs them, and encrypt them with a
   passphrase.
2. Generate symmetric keys with a cryptographic random generator, and pass exactly 32 bytes. Use
   only RSA keys for envelopes and signatures.
3. Use `UnsealOnionEx` for onions from the network, or check `DecodeOnionSize(onion) + 2` against
   the received length before calling `UnsealOnion`. Check that an opened layer holds at least
   `GetAddressSize()` bytes before splitting off the address. Read kernel keys with
   `ReadKernelKeyEx`, or give `ReadKernelKey` a buffer of `GetKernelKeyMaxSize() + 1` bytes.
4. Check every length before the call when a size helper can tell it, and reject input above your
   own limits.
5. Copy a context's output before its next run, and never free it.
6. Use a context on one thread at a time.
7. Give the master passphrase a name of your own, and keep a process to one kind of storage.
8. Remove the master passphrase when the key must be locked again.
9. Treat `false` from `RunVerification`, and every `nullptr` from a decryption, as "do not trust this
   data".

## 10.6 Summary

The library protects the confidentiality, integrity and authenticity of data with AES-256-GCM, RSA
envelopes and RSA signatures from OpenSSL, and protects the caller's process from hostile input with
length checks, strict parsing and the absence of exceptions. Secrets are wiped before they are
freed, and passphrases can be kept in the kernel keyring. It provides no forward secrecy, uses
PKCS #1 v1.5 padding, does not hide onion sizes and does not detect replays. Callers must protect
their keys, check lengths and use contexts as Chapters 2 and 3 describe.
