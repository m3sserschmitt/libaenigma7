// SPDX-License-Identifier: MIT
// Copyright (c) 2022-2026 Romulus-Emanuel Ruja <romulus.ruja@aenigma.ro>

#ifndef TEST_FRAMEWORK_HH
#define TEST_FRAMEWORK_HH

// Minimal dependency-free test harness.
//
// TEST_CASE(Name) { ... } registers a test. Inside a test:
//   CHECK(cond)    record a failure and keep going;
//   REQUIRE(cond)  record a failure and leave the test (use when later steps depend on cond);
//   SKIP("reason") mark the test as skipped (e.g. environment lacks kernel keyrings);
//   SKIP_WITHOUT_KEYRING("reason") skip because a kernel keyring is missing, or fail instead when
//                  the environment variable LIBAENIGMA_TEST_REQUIRE_KEYRING is set (to anything but
//                  "" or "0"), so a CI job that provides keyrings cannot pass with those tests skipped.
//
// TestMain.cc runs every test in its own forked process, so a crash or a sanitizer
// report fails only that test, and LeakSanitizer checks each test in isolation.

#include <cstdlib>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>

namespace aenigma_test
{
    typedef void (*TestFunction)();

    struct TestCase
    {
        const char *name;
        TestFunction function;
    };

    struct SkipTest
    {
        std::string reason;
    };

    // leaves the test as failed; the failure has already been reported
    struct AbortTest
    {
    };

    inline bool KeyringRequired()
    {
        const char *value = std::getenv("LIBAENIGMA_TEST_REQUIRE_KEYRING");
        return value and *value and std::strcmp(value, "0") != 0;
    }

    inline std::vector<TestCase> &Registry()
    {
        static std::vector<TestCase> registry;
        return registry;
    }

    inline int &FailureCount()
    {
        static int failures = 0;
        return failures;
    }

    struct Registrar
    {
        Registrar(const char *name, TestFunction function) { Registry().push_back({name, function}); }
    };

    inline void ReportFailure(const char *file, int line, const char *expression)
    {
        ++FailureCount();
        std::cerr << "    " << file << ":" << line << ": check failed: " << expression << "\n";
    }
}

#define TEST_CASE(name)                                                           \
    static void name();                                                           \
    static const aenigma_test::Registrar name##Registrar(#name, name);            \
    static void name()

#define CHECK(condition)                                                          \
    do                                                                            \
    {                                                                             \
        if (!(condition))                                                         \
        {                                                                         \
            aenigma_test::ReportFailure(__FILE__, __LINE__, #condition);          \
        }                                                                         \
    } while (0)

#define REQUIRE(condition)                                                        \
    do                                                                            \
    {                                                                             \
        if (!(condition))                                                         \
        {                                                                         \
            aenigma_test::ReportFailure(__FILE__, __LINE__, #condition);          \
            return;                                                               \
        }                                                                         \
    } while (0)

#define SKIP(reason) throw aenigma_test::SkipTest{reason}

#define SKIP_WITHOUT_KEYRING(reason)                                              \
    do                                                                            \
    {                                                                             \
        if (aenigma_test::KeyringRequired())                                      \
        {                                                                         \
            aenigma_test::ReportFailure(__FILE__, __LINE__,                       \
                                        reason " (LIBAENIGMA_TEST_REQUIRE_KEYRING is set)"); \
            throw aenigma_test::AbortTest{};                                      \
        }                                                                         \
        SKIP(reason);                                                             \
    } while (0)

#endif
