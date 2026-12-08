#ifndef AENIGMA_TEST_UTILS_HH
#define AENIGMA_TEST_UTILS_HH

#include "cryptography/Aenigma.hh"

#include <memory>
#include <vector>

typedef std::vector<unsigned char> Bytes;

// Owns a CryptoContext so that early returns (REQUIRE) never leak it.
struct ContextDeleter
{
    void operator()(CryptoContext *ctx) const { FreeContext(ctx); }
};

typedef std::unique_ptr<CryptoContext, ContextDeleter> ContextPtr;

// SealOnion returns a buffer allocated with new[] that the caller must delete[].
struct OnionDeleter
{
    void operator()(const unsigned char *onion) const { delete[] onion; }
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
