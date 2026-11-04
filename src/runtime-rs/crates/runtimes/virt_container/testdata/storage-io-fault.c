// Copyright (c) 2026 The Kata Containers Authors
//
// SPDX-License-Identifier: Apache-2.0

// Loaded only into the storage-capture test child. Fault one named archive;
// every other descriptor keeps using the kernel's real I/O implementation.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

static _Atomic unsigned int writes;
static _Atomic int clock_advanced;

static int selected(int fd, const char *mode)
{
    const char *requested = getenv("KATA_STORAGE_IO_FAULT_MODE");
    const char *target = getenv("KATA_STORAGE_IO_FAULT_FILE");
    char descriptor[64];
    char path[PATH_MAX];
    int length;

    if (!requested || !target || strcmp(requested, mode) != 0 ||
        getenv("KATA_STORAGE_IO_FAULT_DISABLED"))
        return 0;
    // The descriptor name itself never contains workload-controlled text.
    length = snprintf(descriptor, sizeof(descriptor), "/proc/self/fd/%d", fd);
    if (length <= 0 || (size_t)length >= sizeof(descriptor))
        _exit(98);
    length = syscall(SYS_readlink, descriptor, path, sizeof(path) - 1);
    if (length < 0)
        return 0;
    path[length] = '\0';
    return strcmp(path, target) == 0;
}

static void record_fault(void)
{
    const char *path = getenv("KATA_STORAGE_IO_FAULT_MARKER");
    int fd;

    if (!path)
        _exit(98);
    fd = syscall(SYS_openat, AT_FDCWD, path,
                 O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
    if (fd < 0 || syscall(SYS_write, fd, "fault\n", 6) != 6 ||
        syscall(SYS_close, fd) != 0)
        _exit(98);
}

ssize_t write(int fd, const void *bytes, size_t length)
{
    if (selected(fd, "write") && atomic_fetch_add(&writes, 1) == 1) {
        record_fault();
        errno = EIO;
        return -1;
    }
    ssize_t result = syscall(SYS_write, fd, bytes, length);
    if (result > 0 && selected(fd, "deadline") &&
        atomic_exchange(&clock_advanced, 1) == 0)
        record_fault();
    return result;
}

int fsync(int fd)
{
    if (selected(fd, "fsync")) {
        record_fault();
        errno = EIO;
        return -1;
    }
    return syscall(SYS_fsync, fd);
}

int clock_gettime(clockid_t clock, struct timespec *time)
{
    int result = syscall(SYS_clock_gettime, clock, time);
    // Advance the child process's monotonic clock after a real archive write.
    // This exercises cancellation between writes without a wall-clock wait.
    if (result == 0 && clock == CLOCK_MONOTONIC &&
        atomic_load(&clock_advanced))
        time->tv_sec += 120;
    return result;
}
