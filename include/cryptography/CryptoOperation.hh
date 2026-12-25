// SPDX-License-Identifier: MIT
// Copyright (c) 2022-2026 Romulus-Emanuel Ruja <romulus.ruja@aenigma.ro>

#ifndef CRYPTO_OPERATION_HH
#define CRYPTO_OPERATION_HH

// what a context was built for; functions that need one kind of context (RunVerification) check it,
// since the other kinds would run on the same input and report success
enum class CryptoOperation
{
    None,
    SymmetricEncryption,
    SymmetricDecryption,
    Sealing,
    Unsealing,
    Signature,
    Verification
};

#endif
