// SPDX-License-Identifier: MIT
// Copyright (c) 2022-2026 Romulus-Emanuel Ruja <romulus.ruja@aenigma.ro>

#ifndef SECURE_MEMORY_HH
#define SECURE_MEMORY_HH

#include <cstddef>

/**
 * @brief Overwrite memory that held secret data (keys, plaintext, passphrases) before it is
 * released. Unlike memset, the compiler cannot remove this as a dead store.
 */
void SecureWipe(void *data, size_t size);

#endif
