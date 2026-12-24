// SPDX-License-Identifier: MIT
// Copyright (c) 2022-2026 Romulus-Emanuel Ruja <romulus.ruja@aenigma.ro>

#include "TestFramework.hh"

#include <csignal>
#include <cstdlib>
#include <cstring>
#include <sys/wait.h>
#include <unistd.h>

using aenigma_test::Registry;
using aenigma_test::TestCase;

static const int SkipExitCode = 77;

// generous upper bound (the slowest test takes about 1s under sanitizers): a test that blocks,
// e.g. on an interactive prompt, fails instead of hanging the whole run
static const unsigned int TestTimeoutSeconds = 60;

// Runs in the forked child; never returns.
static void RunInChild(const TestCase &test)
{
    alarm(TestTimeoutSeconds);

    int exitCode;
    try
    {
        test.function();
        exitCode = aenigma_test::FailureCount() == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
    }
    catch (const aenigma_test::SkipTest &skip)
    {
        std::cerr << "    skipped: " << skip.reason << "\n";
        exitCode = SkipExitCode;
    }
    catch (const aenigma_test::AbortTest &)
    {
        exitCode = EXIT_FAILURE;
    }
    catch (const std::exception &e)
    {
        std::cerr << "    unexpected exception: " << e.what() << "\n";
        exitCode = EXIT_FAILURE;
    }

    std::cerr.flush();
    // exit (not _exit) so that LeakSanitizer runs its end-of-process check.
    exit(exitCode);
}

static bool Selected(const char *name, int argc, char **argv)
{
    if (argc <= 1)
    {
        return true;
    }

    for (int i = 1; i < argc; i++)
    {
        if (strstr(name, argv[i]))
        {
            return true;
        }
    }

    return false;
}

int main(int argc, char **argv)
{
    if (argc == 2 && strcmp(argv[1], "--list") == 0)
    {
        for (const TestCase &test : Registry())
        {
            std::cout << test.name << "\n";
        }
        return EXIT_SUCCESS;
    }

    int passed = 0, failed = 0, skipped = 0;

    for (const TestCase &test : Registry())
    {
        if (!Selected(test.name, argc, argv))
        {
            continue;
        }

        std::cout << test.name << " ... " << std::flush;

        pid_t pid = fork();
        if (pid < 0)
        {
            std::cout << "\033[31mFORK FAILED\033[0m\n";
            failed++;
            continue;
        }

        if (pid == 0)
        {
            RunInChild(test);
        }

        int status = 0;
        waitpid(pid, &status, 0);

        if (WIFEXITED(status) && WEXITSTATUS(status) == EXIT_SUCCESS)
        {
            std::cout << "\033[32mPASS\033[0m\n";
            passed++;
        }
        else if (WIFEXITED(status) && WEXITSTATUS(status) == SkipExitCode)
        {
            std::cout << "\033[33mSKIP\033[0m\n";
            skipped++;
        }
        else if (WIFSIGNALED(status) && WTERMSIG(status) == SIGALRM)
        {
            std::cout << "\033[31mTIMEOUT (" << TestTimeoutSeconds << "s)\033[0m\n";
            failed++;
        }
        else if (WIFSIGNALED(status))
        {
            std::cout << "\033[31mCRASH (signal " << WTERMSIG(status) << ")\033[0m\n";
            failed++;
        }
        else
        {
            std::cout << "\033[31mFAIL\033[0m\n";
            failed++;
        }
    }

    std::cout << "\n"
              << passed << " passed, " << failed << " failed, " << skipped << " skipped\n";

    return failed == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
