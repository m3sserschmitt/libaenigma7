# libaenigma Technical Documentation

In-depth documentation of `libaenigma`, the native cryptographic library of the Aenigma project,
written for developers who call the library from an application and for contributors who change
it. It explains what each function does, the exact byte formats it reads and writes, and why the
library is built the way it is.

This documentation is an addition to the quick-start material in the repository root, not a
replacement for it:

| Document | Use it for |
|---|---|
| [`README.md`](../README.md) | Installing the dependencies and building for Linux, `arm64` and Android |
| [`include/cryptography/Aenigma.hh`](../include/cryptography/Aenigma.hh) | The public API, with a short comment on almost every function (the kernel key functions are declared in `KernelKeys.hh`) |
| This folder | How the library works, how to use it correctly, and how to change it safely |

Where a topic is already covered by one of those documents, the chapters here link to it
instead of repeating it.

## Reading order

Chapters 1 to 3 explain what the library is, how it is put together and how it behaves with
threads, and are worth reading before any other chapter. Chapters 4 to 9 each describe one feature
and can be read in any order. Chapters 10 to 13 cover security, versions, known issues and
contributing.

1. [Introduction](01-introduction.md)
2. [Library architecture](02-library-architecture.md)
3. [Concurrency model](03-concurrency-model.md)
4. [Symmetric encryption](04-symmetric-encryption.md)
5. [Asymmetric encryption](05-asymmetric-encryption.md)
6. [Signatures](06-signatures.md)
7. [Onion routing](07-onion-routing.md)
8. [The master passphrase](08-master-passphrase.md)
9. [Kernel keys](09-kernel-keys.md)
10. [Security model](10-security-model.md)
11. [Version history and migration](11-version-history.md)
12. [Known issues and technical debt](12-known-issues.md)
13. [Contributor guide](13-contributor-guide.md)

## Conventions

- Every chapter opens with a paragraph beginning `**Abstract.**` and closes with a section titled
  `Summary`.
- Sections are numbered hierarchically within their chapter (`4.2`, `4.2.1`), with the number
  written in the heading itself.
- Tables and listings are numbered per chapter and captioned. The caption is a paragraph placed
  directly before the table or code block, for example `**Table 4.1:** Functions for symmetric
  encryption.` or `**Listing 7.1:** Byte layout of an onion layer.` Table and listing numbers are
  referenced in the text in plain form ("Table 4.1").
- Data formats are specified in listings with a compact notation; `‖` denotes concatenation,
  `|x|` the length of `x` in bytes, and each listing defines its remaining symbols.
- Paths are relative to the repository root, for example `src/cryptography/Aenigma.cc`.
- Function signatures are written as in `Aenigma.hh`. Parameters written `int &outLen` are pointers
  in the binary interface (`int *` in C, `out int` in C#).
- *Caller* denotes the application that calls the library. The *node* is the Aenigma server
  (`Enigma5.App`) and the *client* is the Aenigma Android app; both are callers.

The PDF build (below) turns the caption and abstract paragraphs into proper captions and abstract
blocks; on GitHub they appear as ordinary bold-prefixed paragraphs.

## Building the PDF

The chapters are plain Markdown and can be read directly on GitHub or in an editor. A single
PDF containing all chapters can be generated with [pandoc](https://pandoc.org/),
[WeasyPrint](https://weasyprint.org/) and `python3`, which merges the chapters. The Lua filters need
pandoc 2.17 or later; older distributions, such as Ubuntu 22.04 with pandoc 2.9, need the package from
pandoc's [releases page](https://github.com/jgm/pandoc/releases):

```bash
sudo apt-get install weasyprint python3
wget https://github.com/jgm/pandoc/releases/download/3.6.4/pandoc-3.6.4-1-amd64.deb
sudo apt-get install ./pandoc-3.6.4-1-amd64.deb
./docs/build/build-pdf.sh
```

The PDF is written to `docs/dist/libaenigma-technical-documentation.pdf`. The `dist` folder is not
tracked by git.
