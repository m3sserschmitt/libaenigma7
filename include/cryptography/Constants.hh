// SPDX-License-Identifier: MIT
// Copyright (c) 2022-2026 Romulus-Emanuel Ruja <romulus.ruja@aenigma.ro>

#ifndef CONSTANTS_HH
#define CONSTANTS_HH

#define SYMMETRIC_KEY_SIZE 32
#define IV_SIZE 12
#define TAG_SIZE 16
// bytes of the big-endian size header in front of each onion layer
#define ONION_HEADER_SIZE 2
// the name used before 7.2; kept for existing callers, to be removed in 8.0
#define ONION_LENGTH_BYTES ONION_HEADER_SIZE
// largest onion layer envelope the ONION_HEADER_SIZE-byte size header can encode
#define MAX_ONION_ENVELOPE_SIZE 65535
#define ADDRESS_SIZE 32
#ifndef __ANDROID__
#define MAX_KERNEL_KEY_SIZE 256
#define MASTER_PASSPHRASE_MAX_NAME_SIZE 1024
#define MASTER_PASSPHRASE_DEFAULT_NAME "aenigma_master_passphrase"
#define KERNEL_KEY_TYPE "user"
#endif
#endif
