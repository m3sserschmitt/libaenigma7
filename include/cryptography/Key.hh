// SPDX-License-Identifier: MIT
// Copyright (c) 2022-2026 Romulus-Emanuel Ruja <romulus.ruja@aenigma.ro>

#ifndef KEY_HH
#define KEY_HH

class Key
{
protected:
    [[nodiscard]] bool notNullKeyData() const { return this->getKeyData() != nullptr; }

public:
    virtual ~Key() = default;

    /**
     * @brief Initialize encryption / decryption key from buffer. This method should be overridden into any derived class
     * to achieve desired behavior.
     *
     * @param keyData Key material for initialization
     * @param len Size initialization buffer
     * @param passphrase Passphrase for key file decryption (usually for reading private keys)
     * @return true If initialization successful
     * @return false If initialization failed
     */
    virtual bool setKeyData(const unsigned char *keyData, unsigned int len, const char *passphrase) = 0;

    /**
     * @brief Read encryption / decryption key material from file (especially useful for public/private key pairs). Override
     * this method into any derived class to achieve desired behavior
     *
     * @param path Path to file which contains key material for initialization
     * @param passphrase Passphrase for key file decryption (usually for reading private keys)
     * @return true If initialization successful
     * @return false If initialization failed
     */
    virtual bool readKeyFile(const char *path, const char *passphrase) = 0;

    /**
     * @brief release all memory related to the key
     *
     */
    virtual void freeKey() = 0;

    /**
     * @brief Get the Size of key. For symmetric key, it shall return SYMMETRIC_KEY_SIZE.
     * For Asymmetric keys the returned size depends on the key material used for initialization.
     *
     * @return Size Size of the key in bytes
     */
    [[nodiscard]] virtual int getSize() const = 0;

    /**
     * @brief Returns a pointer to the underlying key structure: for symmetric keys it will be an array of
     * unsigned chars; for asymmetric keys an EVP_PKEY structure.
     *
     * @return const void* pointer to underlying key structure.
     */
    [[nodiscard]] virtual const void *getKeyData() const = 0;
};

#endif
