// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#pragma once

/// Concurrent work and forked children with a hang guard.
///
/// A thread stuck in the module (a lock never released) cannot be cancelled,
/// and the fixture's teardown would then wait for the module lock forever.
/// run_threads() therefore ends the process with a failure when its threads
/// are not done by the deadline, so a hang shows as a failed case, not as a
/// ctest timeout. run_in_child() kills a child that is not done by then.

#include <chrono>
#include <climits>
#include <condition_variable>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <functional>
#include <gtest/gtest.h>
#include <latch>
#include <mutex>
#include <string>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <vector>

/// How long concurrent work may take before it counts as a hang: an order of
/// magnitude above the slowest run seen (an ASan build of the module), and no
/// upper bound on how fast the work must be.
constexpr std::chrono::seconds kHangDeadline{ 60 };

/// Run work(0) to work(n - 1) on n threads, started together so their calls
/// interleave, and wait for all of them. Past `deadline` the case fails and
/// the process exits. `work` must not use gtest assertions: it hands its
/// results back for the calling thread to check.
inline void run_threads(
    size_t n,
    const std::function<void(size_t)> &work,
    std::chrono::seconds deadline = kHangDeadline
)
{
    std::latch start(static_cast<std::ptrdiff_t>(n));
    std::mutex m;
    std::condition_variable cv;
    size_t done = 0;
    std::vector<std::thread> workers;
    for (size_t i = 0; i < n; i++)
    {
        workers.emplace_back([&, i] {
            start.arrive_and_wait();
            work(i);
            std::lock_guard<std::mutex> g(m);
            done++;
            cv.notify_all();
        });
    }
    std::unique_lock<std::mutex> lk(m);
    if (!cv.wait_for(lk, deadline, [&] { return done == n; }))
    {
        ADD_FAILURE() << (n - done) << " of " << n << " threads still running after "
                      << deadline.count() << " s: a call hangs";
        std::fflush(stdout);
        std::_Exit(EXIT_FAILURE); /* the stuck threads use this frame's locals */
    }
    lk.unlock();
    for (std::thread &t : workers)
    {
        t.join();
    }
}

/// How often a parent looks whether its child has ended.
constexpr std::chrono::milliseconds kChildPoll{ 10 };

/// Run `body` in a forked child and wait for it. The child hands what `body`
/// returns back through a pipe and leaves with _exit, so no gtest teardown,
/// destructor or leak check runs in it; `body` uses no gtest assertion and
/// returns a short text, "" for success. Returns that text, or why there is
/// none: the child still ran at kHangDeadline and was killed, or it ended
/// another way. Asserts nothing itself, so any thread may call it.
inline std::string run_in_child(const std::function<std::string()> &body)
{
    int fds[2];
    if (pipe(fds) != 0)
    {
        return "pipe() failed";
    }
    pid_t pid = ::fork();
    if (pid == 0)
    {
        close(fds[0]);
        std::string out = body();
        bool sent = (write(fds[1], out.data(), out.size()) == static_cast<ssize_t>(out.size()));
        _exit(sent ? EXIT_SUCCESS : EXIT_FAILURE);
    }
    close(fds[1]);
    if (pid < 0)
    {
        close(fds[0]);
        return "fork() failed";
    }
    auto deadline = std::chrono::steady_clock::now() + kHangDeadline;
    int status = 0;
    pid_t ended = 0;
    while ((ended = waitpid(pid, &status, WNOHANG)) == 0)
    {
        if (std::chrono::steady_clock::now() >= deadline)
        {
            kill(pid, SIGKILL);
            waitpid(pid, &status, 0);
            close(fds[0]);
            return "the child still ran after " + std::to_string(kHangDeadline.count()) +
                   " s and was killed";
        }
        std::this_thread::sleep_for(kChildPoll);
    }
    std::string out;
    char buf[PIPE_BUF];
    ssize_t n = 0;
    while ((n = read(fds[0], buf, sizeof(buf))) > 0)
    {
        out.append(buf, static_cast<size_t>(n));
    }
    close(fds[0]);
    if (ended != pid)
    {
        return "waitpid() failed";
    }
    if (!WIFEXITED(status))
    {
        return "the child died of signal " + std::to_string(WTERMSIG(status));
    }
    if (WEXITSTATUS(status) != EXIT_SUCCESS)
    {
        return "the child could not report its result";
    }
    return out;
}
