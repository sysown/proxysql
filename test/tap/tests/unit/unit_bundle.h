#pragma once

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <sys/wait.h>
#include <unistd.h>

struct UnitBundleCase {
    const char* name;
    int (*run)(int, char**);
};

inline bool run_unit_child(char* program, const char* name) {
    int output[2];
    if (pipe(output) != 0) {
        std::perror("pipe");
        return false;
    }
    const pid_t child = fork();
    if (child == 0) {
        close(output[0]);
        if (dup2(output[1], STDOUT_FILENO) < 0 ||
            dup2(output[1], STDERR_FILENO) < 0) {
            _exit(126);
        }
        close(output[1]);
        char selector[] = "--case";
        char* args[] = {program, selector, const_cast<char*>(name), nullptr};
        execvp(program, args);
        _exit(127);
    }

    close(output[1]);
    if (child < 0) {
        close(output[0]);
        std::perror("fork");
        return false;
    }

    // Keep child TAP and sanitizer messages in the log without adding
    // extra plans or assertions to the suite's top-level TAP stream.
    FILE* stream = fdopen(output[0], "r");
    bool read_ok = false;
    if (stream) {
        char* line = nullptr;
        std::size_t capacity = 0;
        ssize_t length;
        while ((length = getline(&line, &capacity, stream)) >= 0) {
            std::printf("# %s", line);
            if (length > 0 && line[length - 1] != '\n') {
                std::putchar('\n');
            }
        }
        read_ok = !std::ferror(stream);
        std::free(line);
        std::fclose(stream);
    } else {
        close(output[0]);
        std::perror("fdopen");
    }

    int status;
    pid_t result;
    do {
        result = waitpid(child, &status, 0);
    } while (result < 0 && errno == EINTR);

    if (result < 0) {
        std::perror("waitpid");
        return false;
    }
    if (WIFSIGNALED(status)) {
        std::printf("# %s terminated by signal %d\n", name, WTERMSIG(status));
        return false;
    }
    return read_ok && WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

template <std::size_t N>
int run_unit_bundle(const UnitBundleCase (&cases)[N], int argc, char** argv) {
    if (argc >= 3 && std::strcmp(argv[1], "--case") == 0) {
        for (const auto& test : cases) {
            if (std::strcmp(test.name, argv[2]) == 0) {
                return test.run(argc - 2, argv + 2);
            }
        }
        std::fprintf(stderr, "Unknown unit case: %s\n", argv[2]);
        return 2;
    }
    if (argc != 1) {
        std::fprintf(stderr, "Usage: %s [--case NAME [ARGS...]]\n", argv[0]);
        return 2;
    }

    std::printf("1..%zu\n", N);
    std::size_t index = 0;
    bool passed = true;
    for (const auto& test : cases) {
        std::printf("# Running %s\n", test.name);
        std::fflush(stdout);
        const bool ok = run_unit_child(argv[0], test.name);
        std::printf("%s %zu - %s\n", ok ? "ok" : "not ok", ++index, test.name);
        passed = passed && ok;
    }
    return passed ? 0 : 1;
}

inline int run_unit_case(int (*run)(), int, char**) {
    return run();
}

inline int run_unit_case(int (*run)(int, char**), int argc, char** argv) {
    return run(argc, argv);
}
