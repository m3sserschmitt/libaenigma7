# SPDX-License-Identifier: MIT
# Copyright (c) 2022-2026 Romulus-Emanuel Ruja <romulus.ruja@aenigma.ro>

cmake_minimum_required(VERSION 3.22.0)
project(libaenigma VERSION 7.2.0)

option(LIBAENIGMA_ENABLE_SANITIZERS "Build with AddressSanitizer and UndefinedBehaviorSanitizer" OFF)
option(LIBAENIGMA_ENABLE_TSAN "Build with ThreadSanitizer (cannot be combined with LIBAENIGMA_ENABLE_SANITIZERS)" OFF)

if(LIBAENIGMA_ENABLE_SANITIZERS AND LIBAENIGMA_ENABLE_TSAN)
    message(FATAL_ERROR "LIBAENIGMA_ENABLE_SANITIZERS and LIBAENIGMA_ENABLE_TSAN cannot be combined: use separate build directories")
endif()

if(LIBAENIGMA_ENABLE_SANITIZERS)
    add_compile_options(-fsanitize=address,undefined -fno-sanitize-recover=undefined -fno-omit-frame-pointer)
    add_link_options(-fsanitize=address,undefined)
endif()

if(LIBAENIGMA_ENABLE_TSAN)
    add_compile_options(-fsanitize=thread -fno-omit-frame-pointer)
    add_link_options(-fsanitize=thread)
endif()

# compiler warnings for every target built here (GCC and Clang, including the Android NDK)
set(LIBAENIGMA_WARNING_FLAGS $<$<CXX_COMPILER_ID:GNU,Clang,AppleClang>:-Wall -Wextra>)

add_library(aenigma SHARED 
./src/cryptography/AsymmetricKey.cc
./src/cryptography/AsymmetricEvpCipherContext.cc
./src/cryptography/SymmetricEvpCipherContext.cc
./src/cryptography/EvpMdContext.cc
./src/cryptography/EvpCipherContext.cc
./src/cryptography/PublicKey.cc
./src/cryptography/PrivateKey.cc
./src/cryptography/KernelKeys.cc
./src/cryptography/Aenigma.cc
./src/cryptography/SecureMemory.cc
)

include_directories(${CMAKE_CURRENT_SOURCE_DIR}/include)

set_target_properties(aenigma PROPERTIES VERSION ${PROJECT_VERSION} SOVERSION ${PROJECT_VERSION_MAJOR})
target_compile_options(aenigma PRIVATE ${LIBAENIGMA_WARNING_FLAGS})
# PUBLIC: the headers in include/ are C++17 too, so anything that links the library builds as C++17
target_compile_features(aenigma PUBLIC cxx_std_17)
# the version GetLibraryVersion returns: the one in project() above, as in the library's file name
target_compile_definitions(aenigma PRIVATE LIBAENIGMA_VERSION="${PROJECT_VERSION}")

if(ANDROID)
    include_directories(${OPENSSL_ROOT_DIR}/include)

    add_library(crypto SHARED IMPORTED)
    set_target_properties(crypto PROPERTIES IMPORTED_LOCATION ${OPENSSL_ROOT_DIR}/lib/libcrypto.so)

    target_link_libraries(aenigma crypto)
else ()
    add_library(aenigma7 STATIC 
    ./src/cryptography/AsymmetricKey.cc
    ./src/cryptography/AsymmetricEvpCipherContext.cc
    ./src/cryptography/SymmetricEvpCipherContext.cc
    ./src/cryptography/EvpMdContext.cc
    ./src/cryptography/EvpCipherContext.cc
    ./src/cryptography/PublicKey.cc
    ./src/cryptography/PrivateKey.cc
    ./src/cryptography/KernelKeys.cc
    ./src/cryptography/Aenigma.cc
    ./src/cryptography/SecureMemory.cc
    )
    target_compile_options(aenigma7 PRIVATE ${LIBAENIGMA_WARNING_FLAGS})
    target_compile_features(aenigma7 PUBLIC cxx_std_17)
    target_compile_definitions(aenigma7 PRIVATE LIBAENIGMA_VERSION="${PROJECT_VERSION}")

    # OpenSSL 3 is required (EVP API as used here, and the README); set OPENSSL_ROOT_DIR to pick a
    # specific installation. Fails at configure time, with a clear message, when it is missing.
    find_package(OpenSSL 3.0 REQUIRED COMPONENTS Crypto)
    target_link_libraries(aenigma OpenSSL::Crypto)
    target_link_libraries(aenigma7 OpenSSL::Crypto)

    find_path(KEYUTILS_INCLUDE_DIR keyutils.h REQUIRED)
    find_library(KEYUTILS_LIBRARY keyutils REQUIRED)
    target_include_directories(aenigma PRIVATE ${KEYUTILS_INCLUDE_DIR})
    target_include_directories(aenigma7 PRIVATE ${KEYUTILS_INCLUDE_DIR})
    target_link_libraries(aenigma ${KEYUTILS_LIBRARY})
    target_link_libraries(aenigma7 ${KEYUTILS_LIBRARY})

    # the master passphrase name is guarded by a pthread mutex (PrivateKey.cc)
    find_package(Threads REQUIRED)
    target_link_libraries(aenigma Threads::Threads)
    target_link_libraries(aenigma7 Threads::Threads)

    add_executable(aenigma_test
    ./tests/TestMain.cc
    ./tests/ApiTests.cc
    ./tests/SymmetricTests.cc
    ./tests/AsymmetricTests.cc
    ./tests/SignatureTests.cc
    ./tests/OnionTests.cc
    ./tests/MasterPassphraseTests.cc
    ./tests/ConcurrencyTests.cc
    ./tests/KernelKeysTests.cc
    )
    set_target_properties(aenigma_test PROPERTIES CXX_STANDARD 17 CXX_STANDARD_REQUIRED ON)
    target_compile_options(aenigma_test PRIVATE ${LIBAENIGMA_WARNING_FLAGS})
    target_compile_definitions(aenigma_test PRIVATE LIBAENIGMA_TEST_DATA_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests" LIBAENIGMA_TEST_EXPECTED_VERSION="${PROJECT_VERSION}")
    target_include_directories(aenigma_test PRIVATE ${KEYUTILS_INCLUDE_DIR})
    # OpenSSL is linked directly so tests can control it (e.g. make RAND_bytes fail)
    target_link_libraries(aenigma_test aenigma OpenSSL::Crypto Threads::Threads)

    # separate executable: it replaces the global allocator (tests/InstrumentedAllocator.hh) to inject
    # allocation failures and to check that secrets are wiped before memory is freed; it also
    # interposes OpenSSL's context allocators (tests/FailingOpenSslContexts.hh)
    add_executable(aenigma_alloc_test
    ./tests/TestMain.cc
    ./tests/InstrumentedAllocator.cc
    ./tests/FailingOpenSslContexts.cc
    ./tests/AllocationFailureTests.cc
    ./tests/MemoryWipeTests.cc
    )
    set_target_properties(aenigma_alloc_test PROPERTIES CXX_STANDARD 17 CXX_STANDARD_REQUIRED ON)
    target_compile_options(aenigma_alloc_test PRIVATE ${LIBAENIGMA_WARNING_FLAGS})
    target_compile_definitions(aenigma_alloc_test PRIVATE LIBAENIGMA_TEST_DATA_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests")
    target_link_libraries(aenigma_alloc_test aenigma OpenSSL::Crypto ${CMAKE_DL_LIBS})

    enable_testing()
    add_test(NAME aenigma_test COMMAND aenigma_test)
    add_test(NAME aenigma_alloc_test COMMAND aenigma_alloc_test)
endif ()
