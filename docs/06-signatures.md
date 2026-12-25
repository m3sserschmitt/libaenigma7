# 6. Signatures

**Abstract.** This chapter describes how data is signed with an RSA private key and checked with
the public key. It lists the functions, gives the layout of signed data, shows how it is used and
describes when a check fails.

## 6.1 Overview

A signature proves that data was produced by the holder of a private key and was not changed since.
The library hashes the data with SHA-256 and signs the hash with RSA, through OpenSSL's
`EVP_DigestSign*` and `EVP_DigestVerify*` functions. No RSA padding mode is set, so OpenSSL's default
applies: PKCS #1 v1.5 (Chapter 12).

The signature is not returned alone: a signature context returns the data followed by its
signature, and a verification context takes the same form.

## 6.2 Functions

**Table 6.1:** Functions for signatures.

| Function | Purpose |
|---|---|
| `CreateSignatureContext(key, passphrase)` | A context that signs with the PEM private key `key` |
| `CreateSignatureContextFromFile(path, passphrase)` | The same, with the key read from a PEM file |
| `CreateVerificationContext(key)` | A context that checks signatures with the PEM public key `key` |
| `CreateVerificationContextFromFile(path)` | The same, with the key read from a PEM file |
| `Run(ctx, in, inLen, outLen)`, `RunEx(ctx, in, inLen)` | With a signature context: returns the signed data |
| `RunVerification(ctx, in, inLen)` | With a verification context: `true` only if the signature matches |
| `GetSignedDataSize(n, publicKey)` | Size of the signed data for `n` bytes of data; `-1` for an invalid key or if the size would exceed `INT_MAX` |

The private key is loaded as for envelopes, with its passphrase or the master passphrase
(Section 5.4). Both keys must be RSA keys; keys of other types are not rejected but do not work
(Section 5.2).

## 6.3 Data format

**Listing 6.1:** Layout of signed data for private key `sk` and data `d`.

```text
S    = d ‖ sig
sig  = RSA-sign(sk, SHA-256(d))              |sig| = N
|S|  = |d| + N                               (GetSignedDataSize)

N    = size of the RSA key in bytes          (GetPKeySize)
```

To check `S`, the verification context takes its last `N` bytes as the signature and the rest as
the data. The caller gets the data back by taking the first `|S| - N` bytes of `S`.

## 6.4 Usage

**Listing 6.2:** Signing data and checking the signature.

```c++
CryptoContext *signer = CreateSignatureContext(privateKeyPem, "key passphrase");
CryptoContext *verifier = CreateVerificationContext(publicKeyPem);

int signedLen = -1;
const unsigned char *signedData = Run(signer, data, dataLen, signedLen);

bool valid = RunVerification(verifier, signedData, signedLen);

FreeContext(signer);
FreeContext(verifier);
```

`Run` can also be called with a verification context: it returns an empty output (`outLen = 0`)
when the signature matches and `nullptr` when it does not. `RunVerification` gives the same answer
as a `bool`, and is the function to use.

## 6.5 Failures

`RunVerification` returns `false` when:

- the input is shorter than `N` bytes, so it cannot hold a signature;
- any byte of the data or of the signature was changed;
- the signature was made with another key;
- the context is not a verification context (since 7.2; the context is then not run, and its last
  output stays valid);
- any other error happens, such as an allocation failure.

`false` therefore always means "do not trust this data". `true` means only that the holder of the
private key signed exactly this data; what the data means, and whether it is recent, is for the
caller to decide.

Signing fails when the context could not be created (wrong passphrase, invalid key) or memory runs
out.

## 6.6 Summary

The library signs the SHA-256 hash of the data with RSA and appends the `N`-byte signature to the
data. `RunVerification` checks such signed data with the public key and returns `true` only if the
signature matches the data and the key; any other outcome is `false`.
