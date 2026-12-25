// SPDX-License-Identifier: MIT
// Copyright (c) 2022-2026 Romulus-Emanuel Ruja <romulus.ruja@aenigma.ro>

#ifndef TEST_UTILS_HH
#define TEST_UTILS_HH

#include "cryptography/Aenigma.hh"

#include <cstdio>
#include <fcntl.h>
#include <memory>
#include <string>
#include <unistd.h>
#include <vector>

typedef std::vector<unsigned char> Bytes;

// Owns a CryptoContext so that early returns (REQUIRE) never leak it.
struct ContextDeleter
{
    void operator()(CryptoContext *ctx) const { FreeContext(ctx); }
};

typedef std::unique_ptr<CryptoContext, ContextDeleter> ContextPtr;

// SealOnion returns a buffer the caller releases with FreeOnion.
struct OnionDeleter
{
    void operator()(const unsigned char *onion) const { FreeOnion(onion); }
};

typedef std::unique_ptr<const unsigned char, OnionDeleter> OnionPtr;

// Run() returns a pointer owned by the context and invalidated by the next Run();
// copy the output so tests can keep it around.
inline bool RunCopy(CryptoContext *ctx, const unsigned char *in, unsigned int inLen, Bytes &out)
{
    int outLen = 0;
    const unsigned char *result = Run(ctx, in, inLen, outLen);

    if (!result || outLen < 0)
    {
        out.clear();
        return false;
    }

    out.assign(result, result + outLen);
    return true;
}

inline bool RunCopy(CryptoContext *ctx, const Bytes &in, Bytes &out)
{
    return RunCopy(ctx, in.data(), (unsigned int)in.size(), out);
}

inline Bytes ToBytes(const unsigned char *data, unsigned int len)
{
    return Bytes(data, data + len);
}

// Detaches the (forked) test process from its controlling terminal, puts stdin at EOF and
// returns everything `action` wrote to stderr. Without a terminal OpenSSL writes its
// interactive "Enter PEM pass phrase:" prompt to stderr, so this detects any attempt to
// prompt deterministically instead of hanging on a terminal or silently failing in CI.
template <typename Action>
std::string CaptureStderrWithoutTerminal(Action action)
{
    setsid();

    int devNull = open("/dev/null", O_RDONLY);
    dup2(devNull, STDIN_FILENO);
    close(devNull);

    char path[] = "/tmp/aenigma_test_stderr_XXXXXX";
    int captureFd = mkstemp(path);
    int savedStderr = dup(STDERR_FILENO);
    fflush(stderr);
    dup2(captureFd, STDERR_FILENO);

    action();

    fflush(stderr);
    dup2(savedStderr, STDERR_FILENO);
    close(savedStderr);

    std::string captured;
    char buffer[256];
    ssize_t n;
    lseek(captureFd, 0, SEEK_SET);
    while ((n = read(captureFd, buffer, sizeof(buffer))) > 0)
    {
        captured.append(buffer, (size_t)n);
    }
    close(captureFd);
    unlink(path);

    return captured;
}

inline Bytes Pattern(unsigned int len)
{
    Bytes data(len);
    for (unsigned int i = 0; i < len; i++)
    {
        data[i] = (unsigned char)(i * 31 + 7);
    }
    return data;
}

#endif
