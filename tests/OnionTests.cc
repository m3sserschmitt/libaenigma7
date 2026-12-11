#include "TestFramework.hh"
#include "TestUtils.hh"
#include "TestData.hh"

#include <algorithm>
#include <cctype>

// Onion layer layout: size (2 bytes, big endian) | envelope( address (32) | inner payload )
// SealOnion seals keys[0] first, so keys[count - 1] is the outermost layer.

static Bytes AddressBytes()
{
    Bytes bytes(ADDRESS_SIZE);
    for (int i = 0; i < ADDRESS_SIZE; i++)
    {
        bytes[i] = (unsigned char)std::stoi(std::string(address + 2 * i, 2), nullptr, 16);
    }
    return bytes;
}

static int LayerSize(int payloadLen)
{
    return GetEnvelopeSize(payloadLen + ADDRESS_SIZE, publicKey) + ONION_LENGTH_BYTES;
}

TEST_CASE(OnionSealSingleLayerRoundTrip)
{
    const char *keys[] = {publicKey};
    const char *addresses[] = {address};

    int onionLength = 0;
    OnionPtr sealed(SealOnion(plaintext, plaintextLen, keys, addresses, 1, onionLength));
    REQUIRE(sealed);
    CHECK(onionLength == LayerSize(plaintextLen));
    CHECK((int)DecodeOnionSize(sealed.get()) == onionLength - ONION_LENGTH_BYTES);

    ContextPtr ctx(CreateAsymmetricDecryptionContext(privateKey, privateKeyPassphrase));
    REQUIRE(ctx);

    int len = 0;
    const unsigned char *opened = UnsealOnion(ctx.get(), sealed.get(), len);
    REQUIRE(opened);
    REQUIRE(len == ADDRESS_SIZE + plaintextLen);
    CHECK(ToBytes(opened, ADDRESS_SIZE) == AddressBytes());
    CHECK(ToBytes(opened + ADDRESS_SIZE, plaintextLen) == ToBytes(plaintext, plaintextLen));
}

TEST_CASE(OnionSealTwoLayersRoundTrip)
{
    const char *keys[] = {publicKey, publicKey2};
    const char *addresses[] = {address, address};

    int onionLength = 0;
    OnionPtr sealed(SealOnion(plaintext, plaintextLen, keys, addresses, 2, onionLength));
    REQUIRE(sealed);
    int innerSize = LayerSize(plaintextLen);
    CHECK(onionLength == LayerSize(innerSize));
    CHECK(onionLength == 652);

    // outer layer: publicKey2
    ContextPtr outer(CreateAsymmetricDecryptionContext(privateKey2, privateKeyPassphrase));
    REQUIRE(outer);
    int len = 0;
    const unsigned char *layer = UnsealOnion(outer.get(), sealed.get(), len);
    REQUIRE(layer);
    REQUIRE(len == ADDRESS_SIZE + innerSize);
    CHECK(ToBytes(layer, ADDRESS_SIZE) == AddressBytes());

    // inner layer: publicKey
    ContextPtr inner(CreateAsymmetricDecryptionContext(privateKey, privateKeyPassphrase));
    REQUIRE(inner);
    const unsigned char *core = UnsealOnion(inner.get(), layer + ADDRESS_SIZE, len);
    REQUIRE(core);
    REQUIRE(len == ADDRESS_SIZE + plaintextLen);
    CHECK(ToBytes(core + ADDRESS_SIZE, plaintextLen) == ToBytes(plaintext, plaintextLen));
}

TEST_CASE(OnionLayersMustBePeeledInOrder)
{
    const char *keys[] = {publicKey, publicKey2};
    const char *addresses[] = {address, address};

    int onionLength = 0;
    OnionPtr sealed(SealOnion(plaintext, plaintextLen, keys, addresses, 2, onionLength));
    REQUIRE(sealed);

    ContextPtr inner(CreateAsymmetricDecryptionContext(privateKey, privateKeyPassphrase));
    REQUIRE(inner);
    int len = 0;
    CHECK(!UnsealOnion(inner.get(), sealed.get(), len));
    CHECK(len == -1);
}

TEST_CASE(OnionUnsealKnownVector)
{
    ContextPtr ctx(CreateAsymmetricDecryptionContext(privateKey, privateKeyPassphrase));
    REQUIRE(ctx);

    int len = 0;
    const unsigned char *opened = UnsealOnion(ctx.get(), onion, len);
    REQUIRE(opened);
    REQUIRE(len == ADDRESS_SIZE + plaintextLen);
    CHECK(ToBytes(opened + ADDRESS_SIZE, plaintextLen) == ToBytes(plaintext, plaintextLen));
}

TEST_CASE(OnionSealWithInvalidKeyFails)
{
    const char *keyLists[][2] = {{publicKey, invalidPublicKey}, {invalidPublicKey, publicKey}, {publicKey, nullptr}};
    const char *addresses[] = {address, address};

    for (auto &keys : keyLists)
    {
        int onionLength = 0;
        OnionPtr sealed(SealOnion(plaintext, plaintextLen, keys, addresses, 2, onionLength));
        CHECK(!sealed);
        CHECK(onionLength == -1);
    }
}

TEST_CASE(OnionSealWithInvalidAddressFails)
{
    const char *keys[] = {publicKey, publicKey2};
    std::string tooShort(address, 2 * ADDRESS_SIZE - 2);
    std::string tooLong = std::string(address) + "00";
    std::string notHex = "zz" + std::string(address + 2);

    for (const char *bad : {(const char *)nullptr, tooShort.c_str(), tooLong.c_str(), notHex.c_str(), ""})
    {
        for (int position = 0; position < 2; position++)
        {
            const char *addresses[] = {address, address};
            addresses[position] = bad;

            int onionLength = 0;
            OnionPtr sealed(SealOnion(plaintext, plaintextLen, keys, addresses, 2, onionLength));
            CHECK(!sealed);
            CHECK(onionLength == -1);
        }
    }
}

TEST_CASE(OnionUnsealWithInvalidKeyFails)
{
    ContextPtr ctx(CreateAsymmetricDecryptionContext(invalidPrivateKey, privateKeyPassphrase));

    int len = 0;
    CHECK(!UnsealOnion(ctx.get(), onion, len));
    CHECK(len == -1);
}

TEST_CASE(OnionUnsealWithOtherKeyFails)
{
    ContextPtr ctx(CreateAsymmetricDecryptionContext(otherPrivateKey));
    REQUIRE(ctx);

    int len = 0;
    CHECK(!UnsealOnion(ctx.get(), onion, len));
    CHECK(len == -1);
}

TEST_CASE(OnionUnsealDetectsTampering)
{
    ContextPtr ctx(CreateAsymmetricDecryptionContext(privateKey, privateKeyPassphrase));
    REQUIRE(ctx);

    for (int position : {ONION_LENGTH_BYTES, ONION_LENGTH_BYTES + 256, onionLen - 1})
    {
        Bytes tampered = ToBytes(onion, onionLen);
        tampered[position] ^= 0x01;
        int len = 0;
        CHECK(!UnsealOnion(ctx.get(), tampered.data(), len));
        CHECK(len == -1);
    }
}

TEST_CASE(OnionUnsealNullArgumentsFail)
{
    ContextPtr ctx(CreateAsymmetricDecryptionContext(privateKey, privateKeyPassphrase));
    REQUIRE(ctx);

    int len = 0;
    CHECK(!UnsealOnion(ctx.get(), nullptr, len));
    CHECK(len == -1);

    len = 0;
    CHECK(!UnsealOnion(nullptr, onion, len));
    CHECK(len == -1);
}

TEST_CASE(OnionDecodeSize)
{
    const unsigned char zero[] = {0, 0}, small[] = {0, 200}, known[] = {1, 76}, max[] = {255, 255};
    CHECK(DecodeOnionSize(zero) == 0);
    CHECK(DecodeOnionSize(small) == 200);
    CHECK(DecodeOnionSize(known) == 332);
    CHECK(DecodeOnionSize(max) == 65535);
    CHECK(DecodeOnionSize(onion) == (unsigned int)onionLen - ONION_LENGTH_BYTES);
    CHECK(DecodeOnionSize(nullptr) == 0);
}

TEST_CASE(OnionDecodeSizeEveryHeaderValue)
{
    // the header is 2 bytes, big-endian: check every value it can hold
    unsigned int mismatches = 0;
    for (unsigned int size = 0; size <= MAX_ONION_ENVELOPE_SIZE; size++)
    {
        const unsigned char header[] = {(unsigned char)(size >> 8), (unsigned char)(size & 0xFF)};
        if (DecodeOnionSize(header) != size)
        {
            mismatches++;
        }
    }
    CHECK(mismatches == 0);
}

TEST_CASE(OnionSealFailsCleanlyWhenEncryptionFails)
{
    // an EC key passes the size pre-check (GetPKeySize > 0) but envelope sealing rejects it
    REQUIRE(GetPKeySize(ecPublicKey) > 0);
    ContextPtr ctx(CreateAsymmetricEncryptionContext(ecPublicKey));
    int outLen = 0;
    REQUIRE(!Run(ctx.get(), plaintext, plaintextLen, outLen));

    for (int position = 0; position < 2; position++)
    {
        const char *keys[] = {publicKey, publicKey};
        const char *addresses[] = {address, address};
        keys[position] = ecPublicKey;

        int onionLength = 0;
        OnionPtr sealed(SealOnion(plaintext, plaintextLen, keys, addresses, 2, onionLength));
        CHECK(!sealed);
        CHECK(onionLength == -1);
    }
}

TEST_CASE(OnionSealNullArgumentsFail)
{
    const char *keys[] = {publicKey};
    const char *addresses[] = {address};
    int onionLength = 0;

    CHECK(!OnionPtr(SealOnion(plaintext, plaintextLen, nullptr, addresses, 1, onionLength)));
    CHECK(onionLength == -1);

    onionLength = 0;
    CHECK(!OnionPtr(SealOnion(plaintext, plaintextLen, keys, nullptr, 1, onionLength)));
    CHECK(onionLength == -1);

    onionLength = 0;
    CHECK(!OnionPtr(SealOnion(nullptr, plaintextLen, keys, addresses, 1, onionLength)));
    CHECK(onionLength == -1);
}

TEST_CASE(OnionSealEmptyPayloadRoundTrip)
{
    const char *keys[] = {publicKey};
    const char *addresses[] = {address};
    unsigned char empty[1] = {0};
    ContextPtr ctx(CreateAsymmetricDecryptionContext(privateKey, privateKeyPassphrase));
    REQUIRE(ctx);

    // a null payload with zero length is an empty payload, like for Run
    for (const unsigned char *payload : {(const unsigned char *)empty, (const unsigned char *)nullptr})
    {
        int onionLength = 0;
        OnionPtr sealed(SealOnion(payload, 0, keys, addresses, 1, onionLength));
        REQUIRE(sealed);
        CHECK(onionLength == LayerSize(0));

        int len = 0;
        const unsigned char *opened = UnsealOnion(ctx.get(), sealed.get(), len);
        REQUIRE(opened);
        CHECK(len == ADDRESS_SIZE);
        CHECK(ToBytes(opened, ADDRESS_SIZE) == AddressBytes());
    }
}

// the 2-byte size header limits each layer's envelope to MAX_ONION_ENVELOPE_SIZE (65535) bytes
static const int MaxSingleLayerPayload = MAX_ONION_ENVELOPE_SIZE - (256 + IV_SIZE + TAG_SIZE + ADDRESS_SIZE); // 65219

TEST_CASE(OnionSealLargestPayloadThatFitsRoundTrips)
{
    const char *keys[] = {publicKey};
    const char *addresses[] = {address};
    Bytes payload = Pattern(MaxSingleLayerPayload);

    int onionLength = 0;
    OnionPtr sealed(SealOnion(payload.data(), (unsigned int)payload.size(), keys, addresses, 1, onionLength));
    REQUIRE(sealed);
    CHECK(onionLength == MAX_ONION_ENVELOPE_SIZE + ONION_LENGTH_BYTES);
    CHECK((int)DecodeOnionSize(sealed.get()) == MAX_ONION_ENVELOPE_SIZE);

    ContextPtr ctx(CreateAsymmetricDecryptionContext(privateKey, privateKeyPassphrase));
    REQUIRE(ctx);
    int len = 0;
    const unsigned char *opened = UnsealOnion(ctx.get(), sealed.get(), len);
    REQUIRE(opened);
    REQUIRE(len == ADDRESS_SIZE + MaxSingleLayerPayload);
    CHECK(ToBytes(opened + ADDRESS_SIZE, MaxSingleLayerPayload) == payload);
}

TEST_CASE(OnionSealRejectsLayerLargerThanSizeHeader)
{
    const char *keys[] = {publicKey, publicKey2};
    const char *addresses[] = {address, address};

    // one byte too large for a single layer
    Bytes tooLarge = Pattern(MaxSingleLayerPayload + 1);
    int onionLength = 0;
    CHECK(!OnionPtr(SealOnion(tooLarge.data(), (unsigned int)tooLarge.size(), keys, addresses, 1, onionLength)));
    CHECK(onionLength == -1);

    // fits in the inner layer, but the outer layer adds its own overhead and overflows
    Bytes fitsOnce = Pattern(MaxSingleLayerPayload);
    onionLength = 0;
    CHECK(!OnionPtr(SealOnion(fitsOnce.data(), (unsigned int)fitsOnce.size(), keys, addresses, 2, onionLength)));
    CHECK(onionLength == -1);
}

TEST_CASE(OnionSealRejectsHugeLengthBeforeReading)
{
    // the length check must come before any copy and must not overflow the size arithmetic
    const char *keys[] = {publicKey};
    const char *addresses[] = {address};
    Bytes small = Pattern(16);

    for (unsigned int len : {70000u, 0x7FFFFFFFu, 0xFFFFFFFFu - ADDRESS_SIZE, 0xFFFFFFFFu})
    {
        int onionLength = 0;
        CHECK(!OnionPtr(SealOnion(small.data(), len, keys, addresses, 1, onionLength)));
        CHECK(onionLength == -1);
    }
}

TEST_CASE(OnionSealWithZeroLayersFails)
{
    const char *keys[] = {publicKey};
    const char *addresses[] = {address};

    // outLen starts with a value other than -1, so an unset output is detected
    int onionLength = 12345;
    CHECK(!OnionPtr(SealOnion(plaintext, plaintextLen, keys, addresses, 0, onionLength)));
    CHECK(onionLength == -1);
}

TEST_CASE(OnionSealRejectsMalformedHexAddress)
{
    const char *keys[] = {publicKey};
    std::string valid(address);

    // each replaces the first byte (two characters) of an otherwise valid address
    for (const char *badPair : {"0x", "0X", "+f", "-1", " f", "f ", "\tf", "g0", "0g", "zz", "\x01\x02"})
    {
        std::string bad = badPair + valid.substr(2);
        REQUIRE(bad.size() == valid.size());
        const char *addresses[] = {bad.c_str()};

        int onionLength = 0;
        CHECK(!OnionPtr(SealOnion(plaintext, plaintextLen, keys, addresses, 1, onionLength)));
        CHECK(onionLength == -1);
    }

    // a malformed byte in the middle or at the end is rejected as well
    for (size_t position : {valid.size() / 2, valid.size() - 1})
    {
        std::string bad = valid;
        bad[position] = 'x';
        const char *addresses[] = {bad.c_str()};

        int onionLength = 0;
        CHECK(!OnionPtr(SealOnion(plaintext, plaintextLen, keys, addresses, 1, onionLength)));
        CHECK(onionLength == -1);
    }

    // the old parser accepted an address made of repeated "0x" prefixes
    std::string allPrefixes;
    for (int i = 0; i < ADDRESS_SIZE; i++)
    {
        allPrefixes += "0x";
    }
    const char *addresses[] = {allPrefixes.c_str()};
    int onionLength = 0;
    CHECK(!OnionPtr(SealOnion(plaintext, plaintextLen, keys, addresses, 1, onionLength)));
    CHECK(onionLength == -1);
}

TEST_CASE(OnionSealAcceptsUppercaseHexAddress)
{
    std::string upper(address);
    std::transform(upper.begin(), upper.end(), upper.begin(), ::toupper);
    const char *keys[] = {publicKey};
    const char *addresses[] = {upper.c_str()};

    int onionLength = 0;
    OnionPtr sealed(SealOnion(plaintext, plaintextLen, keys, addresses, 1, onionLength));
    REQUIRE(sealed);

    ContextPtr ctx(CreateAsymmetricDecryptionContext(privateKey, privateKeyPassphrase));
    REQUIRE(ctx);
    int len = 0;
    const unsigned char *opened = UnsealOnion(ctx.get(), sealed.get(), len);
    REQUIRE(opened);
    CHECK(ToBytes(opened, ADDRESS_SIZE) == AddressBytes());
}
