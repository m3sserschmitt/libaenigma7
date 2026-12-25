## libaenigma - Cryptography Library of Aenigma

![Status](https://img.shields.io/badge/status-active-brightgreen)
![OpenSSL](https://img.shields.io/badge/openssl-%3E%3D%203.0-blue)
![C++](https://img.shields.io/badge/c%2B%2B-17-blue)
![Platform](https://img.shields.io/badge/platform-linux%20amd64%20%7C%20arm64%20%7C%20android-lightgrey)
[![CI](https://github.com/m3sserschmitt/libaenigma7/actions/workflows/ci.yml/badge.svg)](https://github.com/m3sserschmitt/libaenigma7/actions/workflows/ci.yml)

libaenigma is the cryptography library of the Aenigma federated messaging system: AES-256-GCM
encryption, RSA envelopes and signatures, onion layers, and a master passphrase kept in the Linux
kernel keyring, behind a C interface usable from C++, C#, Java and other languages. The
[documentation](docs/README.md) describes each feature in its own chapter.

### Getting Started

These instructions will get you a copy of the project up and running on your local
machine.

### Prerequisites

These instructions will guide you through the building process for multiple platforms
and assumes that
the following commands will be used on a Debian/Ubuntu distro.
You need `OpenSSL` library to be installed on your machine. Type this command in your
terminal:

`openssl version`

If you see something similar to this:
`OpenSSL 3.0.11 19 Sep 2023 (Library: OpenSSL 3.0.11 19 Sep 2023)`, it means that you
have OpenSSL installed. Otherwise checkout [OpenSSL](https://www.openssl.org/) for
details about installation process. You will also need `openssl-dev` and
`libkeyutils-dev` installed in order to compile the source code. This packages could be
installed using:

```bash
sudo apt-get install -y libssl-dev libkeyutils-dev gcc g++ make cmake
```

If you intend to build for Debian/Ubuntu arm64, you need the cross compiler and the arm64
versions of `libssl-dev` and `libkeyutils-dev`. On Ubuntu, arm64 packages come from
`ports.ubuntu.com`, not from the usual archive: first mark every existing `deb` line in
`/etc/apt/sources.list` and `/etc/apt/sources.list.d/` as `[arch=amd64]` (for example
`deb [arch=amd64] http://archive.ubuntu.com/ubuntu/ jammy main`), so that `apt update` does not
look for arm64 packages there, then add the arm64 sources and install the packages (replace
`jammy` with your release):

```bash
sudo tee /etc/apt/sources.list.d/arm64-ports.list <<'LIST'
deb [arch=arm64] http://ports.ubuntu.com/ubuntu-ports jammy main restricted universe multiverse
deb [arch=arm64] http://ports.ubuntu.com/ubuntu-ports jammy-updates main restricted universe multiverse
deb [arch=arm64] http://ports.ubuntu.com/ubuntu-ports jammy-security main restricted universe multiverse
LIST
sudo dpkg --add-architecture arm64
sudo apt update
sudo apt install -y gcc-aarch64-linux-gnu g++-aarch64-linux-gnu make cmake libssl-dev:arm64 libkeyutils-dev:arm64
```

On Debian, the regular archive already carries arm64 packages, so only the last three commands are
needed. To run the arm64 tests on an amd64 machine, also install `qemu-user-static`.

If you intend to build for Android, make sure to have Android SDK installed on your
machine and export its location like this

```bash
export ANDROID_NDK_ROOT=<ndk-path>
export PATH=<ndk-path>/toolchains/llvm/prebuilt/<system>/bin:$PATH
```

>In the previous commands `<ndk-path>` is the path of your installed Android NDK and
>`<system>` is your local machine OS: `linux-x86_64`, `darwin-x86_64`, `windows-x86_64`,
`windows` etc.


### Building

The build process is automated by a series of scrips.

```bash
# go to source code:
cd /path/to/local/repository

# ensure all scripts in repository folder are executable:
sudo chmod +x ./*.sh

# build for current platform:
./build.sh

# build for arm64:
./build-arm64.sh

# build for android arm64-v8a, armeabi-v7a, x86, x86_64
# step 1: build openssl for android
./build-openssl-android.sh

# step 2: build the library and link against the prebuild version of openssl
./build-android.sh
```

### License

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

This project is licensed under the MIT License. Feel free to copy, modify and
distribute it - see the [LICENSE](LICENSE) file for details.

### Contact

You can report errors or suggest improvements at [contact@aenigma.ro](mailto:contact@aenigma.ro)
