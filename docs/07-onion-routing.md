# 7. Onion routing

**Abstract.** This chapter describes onions: data wrapped in several layers of envelopes, one for
each stop on its path. It shows how a path maps to the arguments of `SealOnion`, gives the exact
byte layout of a layer and its size limits, and describes how a layer is removed. It compares the
two functions that remove a layer, `UnsealOnionEx` and `UnsealOnion`, and the two ways to release
an onion. It ends with how sealing and unsealing fail.

## 7.1 Overview

An onion lets data travel through several stops, each of which learns only the next stop. The
sender wraps the data in one envelope (Chapter 5) per stop, from the inside out. Each envelope holds
the address of the next stop followed by the next envelope. Each stop removes its own layer with its
private key, reads the next address and passes the rest on.

In Aenigma, the client builds onions with `SealOnion`, the nodes remove one layer each with
`UnsealOnionEx` (or `UnsealOnion`), and the recipient's client removes the last layer.

## 7.2 Functions

**Table 7.1:** Functions for onions.

| Function | Purpose |
|---|---|
| `SealOnion(plaintext, plaintextLen, keys, addresses, count, outLen)` | Builds an onion of `count` layers; the result belongs to the caller |
| `FreeOnion(onion)` | Releases an onion returned by `SealOnion` (7.2) |
| `UnsealOnionEx(ctx, onion, onionLen, plaintextLen)` | Removes one layer, checking the onion's length (7.2) |
| `UnsealOnion(ctx, onion, plaintextLen)` | Removes one layer, trusting the length in the onion |
| `DecodeOnionSize(onion)` | Reads the 2-byte length prefix; `0` for `nullptr` |
| `GetAddressSize()` | 32, the size of a raw address |
| `GetOnionHeaderSize()` | 2, the size of the length prefix (7.2) |
| `GetMaxOnionEnvelopeSize()` | 65 535, the largest envelope the prefix can describe (7.2) |

## 7.3 Data format

**Listing 7.1:** Layout of one onion layer for public key `pk`, next address `a` and inner data `m`.

```text
O    = L ‖ E
L    = |E| as a 2-byte big-endian number     (DecodeOnionSize; so |E| <= 65 535)
E    = envelope(pk, a_raw ‖ m)               (Listing 5.1)
a_raw= the 32 raw bytes of address a
m    = the next onion layer, with its own prefix, or the plaintext

|O|  = 2 + N + 28 + 32 + |m|                 overhead per layer = N + 62
```

With 4096-bit keys (`N = 512`), each layer adds 574 bytes.

An address is given to `SealOnion` as text: exactly 64 hexadecimal characters, upper or lower case,
with nothing before or after them. In Aenigma it is the SHA-256 hash of a public key. Inside the
onion it is stored as 32 raw bytes, and `UnsealOnionEx` returns it in that form.

## 7.4 Building an onion

`SealOnion` builds the onion from the inside out. Layer `0` is sealed first, around the plaintext;
each next layer is sealed around the previous one. So **`keys[0]` makes the innermost layer and
`keys[count - 1]` the outermost**, and the onion must first be sent to the holder of
`keys[count - 1]`.

**Listing 7.2:** Arguments of `SealOnion` for a path `(n_1, ..., n_k)` to a recipient `r`.

```text
pk(x) = public key of x,  a(x) = address of x,  m = plaintext

keys      = [ pk(n_k),  pk(n_(k-1)),  ...,  pk(n_1) ]
addresses = [ a(r),     a(n_k),       ...,  a(n_2)  ]
count     = k

result    = O_1, sent to n_1
```

Node `n_1` removes the outermost layer and finds `a(n_2)`; node `n_k` removes the innermost layer
and finds `a(r)` and `m`. The innermost layer has no next stop: its address is only a filler,
usually the recipient's address, and nothing needs to read it. If the recipient holds a key of its
own, the sender can add one more layer for it, as the Aenigma client does.

**Table 7.2:** Arguments of `SealOnion`.

| Argument | Requirement |
|---|---|
| `plaintext`, `plaintextLen` | The data. `plaintext` may be `nullptr` only if `plaintextLen` is 0. |
| `keys` | `count` PEM public keys. |
| `addresses` | `count` addresses, 64 hexadecimal characters each. |
| `count` | At least 1. |
| `outLen` | Receives the length of the onion, or `-1` on failure. |

The onion that `SealOnion` returns belongs to the caller, who releases it with `FreeOnion`
(Section 7.6).

### 7.4.1 Size limits

The 2-byte prefix limits every envelope to 65 535 bytes. Since the outermost layer holds all the
others, the whole onion is limited to 65 537 bytes. `SealOnion` fails when a layer would be larger.

**Listing 7.3:** Largest plaintext for `k` layers with keys of `N` bytes.

```text
|O_1| = |m| + k * (N + 62)  <=  65 537
|m|   <= 65 537 - k * (N + 62)

example: k = 7, N = 512  ->  |m| <= 61 519
```

A caller may set a much lower limit for itself. The node, for example, accepts onions of at most
12 288 bytes.

## 7.5 Removing a layer

The holder of a layer's private key creates a decryption context for it (Section 5.4) and calls
`UnsealOnionEx`. The result is the opened layer, returned as it is. A layer built by `SealOnion`
holds the 32-byte next address followed by the inner data (Listing 7.4), but the library does not
check this: the sender controls what is inside the envelope, and an innermost layer built by other
means may hold no address at all. A stop that splits off the address must first check that the
layer is at least `GetAddressSize()` bytes long (Listing 7.5); otherwise a forged short layer makes
`len - GetAddressSize()` negative, which as an unsigned length means reading far past the buffer.

**Listing 7.4:** What `UnsealOnionEx` returns for a layer `O = L ‖ E` built by `SealOnion`.

```text
P        = open-envelope(sk, E)              (Listing 5.1)
P        = a_raw ‖ m                         (only by convention: |P| may be below 32)
next     = first 32 bytes of P
m        = the rest of P, |m| = |P| - 32     (the next layer, or the plaintext)
```

**Listing 7.5:** Removing a layer and passing the rest on.

```c++
CryptoContext *ctx = CreateAsymmetricDecryptionContext(myPrivateKeyPem, "passphrase");

int len = -1;
const unsigned char *out = UnsealOnionEx(ctx, onion, onionLen, len);
if (out && len >= GetAddressSize())   // the sender controls the layer: check before splitting
{
    const unsigned char *next = out;                     // GetAddressSize() bytes
    const unsigned char *inner = out + GetAddressSize();
    unsigned int innerLen = len - GetAddressSize();
    // copy inner before the next run of ctx, then send it to next
}
```

For the next stop, `innerLen` is exactly the `onionLen` of the inner layer.

### 7.5.1 UnsealOnionEx and UnsealOnion

The length prefix of an onion is input from the network, and cannot be trusted. The two functions
differ in how they use it.

**Table 7.3:** `UnsealOnionEx` and `UnsealOnion` compared.

| | `UnsealOnionEx` (7.2) | `UnsealOnion` |
|---|---|---|
| Knows the length of the buffer | Yes, `onionLen` | No |
| Prefix larger than the buffer (truncated onion, forged prefix) | Rejected, nothing is read | **Reads past the end of the buffer** |
| Bytes after the envelope | Rejected | Ignored |
| Fit for onions from the network | Yes | Only if the caller checks the length first |

`UnsealOnionEx` accepts an onion only if `onionLen` is exactly `DecodeOnionSize(onion) + 2`. Before
7.2, callers had to make this check themselves; the node does it before every call to
`UnsealOnion`. `UnsealOnion` remains for existing callers (Chapter 11); new code should use
`UnsealOnionEx`.

`onionLen` must be the length of the onion itself. The size of a larger receive buffer that holds
the onion is rejected, because the extra bytes would not be covered by the envelope's tag.

## 7.6 Releasing an onion

The onion returned by `SealOnion` is allocated with C++ `new[]`.

- **`FreeOnion(onion)`** (7.2) releases it. It works from any language, and accepts `nullptr`.
- **`delete[] onion`** still works for C++ callers written before 7.2.

Callers in C, Java, C# and other languages cannot call `delete[]` and must use `FreeOnion`. The onion
is ciphertext only, so it is not wiped. The output of `UnsealOnionEx` belongs to the context and is
never released by the caller (Table 2.4).

## 7.7 Failures

**Table 7.4:** When onion functions fail.

| Function | Fails when |
|---|---|
| `SealOnion` | `count` is 0; `keys` or `addresses`, or one of their entries, is `nullptr`; a key is not a valid PEM public key; an address is not 64 hexadecimal characters; a layer would exceed 65 535 bytes; `plaintext` is `nullptr` with a non-zero length; memory runs out |
| `UnsealOnionEx` | `ctx` or `onion` is `nullptr`; `ctx` is not a private-key decryption context (since 7.2); `onionLen` is not `DecodeOnionSize(onion) + 2`; the envelope cannot be opened (Table 5.3) |
| `UnsealOnion` | `ctx` or `onion` is `nullptr`; `ctx` is not a private-key decryption context (since 7.2); the envelope cannot be opened |

On failure, `SealOnion` returns `nullptr` and sets `outLen` to `-1`. The layer being sealed when the
failure happens still holds its address and payload unencrypted, which for the innermost layer is the
plaintext. `SealOnion` therefore wipes every layer buffer before freeing it, whether it failed or
not. The unseal functions return `nullptr` and set `plaintextLen` to `-1`.

## 7.8 Summary

An onion is a chain of envelopes, each with a 2-byte length prefix and, when built by `SealOnion`,
holding the 32-byte address of the next stop. `SealOnion` builds it from the inside out, so
`keys[count - 1]` is the outermost layer, and each layer adds `N + 62` bytes, up to 65 535 bytes per
envelope. A stop removes its layer with `UnsealOnionEx`, which checks the onion's exact length
before reading it, and gets the next address followed by the next layer; the library returns the
layer as it is, so the stop checks it holds at least 32 bytes before splitting it. `UnsealOnion`
trusts the prefix and must be guarded by the caller. Onions from `SealOnion` are released with
`FreeOnion`.
