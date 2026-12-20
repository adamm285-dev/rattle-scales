/*
 * scales_spawn_wait: minimal, audited Linux process spawn shim for scales-native.
 *
 * Why this exists:
 *   Rattle's std::os::linux intentionally refuses fork/execve/wait4 as pure
 *   syscalls (compiler/backend/refinement/model/process/src/Refusals.antt).
 *   scales_core and scales_sha256 remain 100% zero-FFI and 0-axiom proved;
 *   only this single C translation unit handles fork + fexecve + waitpid.
 *
 * Security and Rattle FFI invariants obeyed:
 *   1. Stack usage stays under ~20 KiB (well below Rattle's 100 KiB
 *      --foreign-stack guard); zero direct malloc/alloca/VLA in this shim
 *      (note: glibc realpath() may use internal scratch memory for paths > 1 KiB).
 *   2. Rejects relative paths, embedded NULs, ".." segments, non-regular or
 *      non-executable files, non-ELF files (blocks #!/bin/sh scripts), and
 *      symlinks resolving outside the basename allowlist.
 *   3. Hardcoded C-level basename allowlist ("rattle" or "antt-core") on BOTH
 *      the requested path and the canonical realpath() target.
 *   4. Eliminates realpath()/execve() TOCTOU by opening the canonical path with
 *      O_RDONLY | O_NOFOLLOW | O_CLOEXEC, verifying fstat() + ELF magic on the
 *      open fd, and executing via fexecve(fd, ...).
 *   5. Scrubs dynamic-linker injection env vars (LD_PRELOAD, LD_AUDIT,
 *      LD_LIBRARY_PATH, LD_DEBUG, LD_ORIGIN_PATH, LD_PROFILE, GCONV_PATH).
 *   6. In the child after fork(): resets SIGPIPE to SIG_DFL and unblocks all
 *      signals per compiler/backend/abi/ffi/README.md, optionally applies a
 *      bounded RLIMIT_AS (rejecting RLIM_INFINITY / UINT64_MAX), calls fexecve(),
 *      and ALWAYS terminates via _exit() without ever returning to Rattle code.
 *   7. Parent closes fd, loops waitpid() across EINTR, and returns normalized
 *      status (0..255 on exit/signal, negative error code on rejection/error).
 */

#define _GNU_SOURCE
#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

#define SCALES_MAX_EXE_LEN 4096
#define SCALES_MAX_ARGS 512
#define SCALES_MAX_ENV 512
#define SCALES_MAX_ARGV_BLOB (256u * 1024u)
#define SCALES_MIN_MEM_LIMIT_BYTES (512ULL * 1024ULL * 1024ULL)
#define SCALES_MAX_MEM_LIMIT_BYTES (16ULL * 1024ULL * 1024ULL * 1024ULL * 1024ULL)

static int has_dotdot_segment(const char *path) {
    const char *p = path;
    while (*p != '\0') {
        while (*p == '/') {
            p++;
        }
        const char *seg_start = p;
        while (*p != '\0' && *p != '/') {
            p++;
        }
        size_t seg_len = (size_t)(p - seg_start);
        if (seg_len == 2 && seg_start[0] == '.' && seg_start[1] == '.') {
            return 1;
        }
    }
    return 0;
}

static int basename_is_allowlisted(const char *path) {
    const char *slash = strrchr(path, '/');
    const char *base = (slash != NULL) ? (slash + 1) : path;
    return (strcmp(base, "rattle") == 0) || (strcmp(base, "antt-core") == 0);
}

static int env_entry_is_dangerous(const char *entry) {
    static const char *const blocked[] = {
        "LD_PRELOAD=",
        "LD_AUDIT=",
        "LD_LIBRARY_PATH=",
        "LD_DEBUG=",
        "LD_ORIGIN_PATH=",
        "LD_PROFILE=",
        "LD_DYNAMIC_WEAK=",
        "GCONV_PATH=",
        "BASH_ENV=",
        "ENV=",
    };
    for (size_t i = 0; i < sizeof(blocked) / sizeof(blocked[0]); i++) {
        size_t len = strlen(blocked[i]);
        if (strncmp(entry, blocked[i], len) == 0) {
            return 1;
        }
    }
    return 0;
}

int32_t scales_spawn_wait(
    const uint8_t *exe,
    size_t exe_len,
    const uint8_t *argv_blob,
    size_t argv_blob_len,
    size_t argc,
    uint64_t mem_limit_bytes
) {
    if (exe == NULL || exe_len == 0 || exe_len >= SCALES_MAX_EXE_LEN) {
        return -1;
    }
    if (exe[0] != '/') {
        return -2;
    }
    for (size_t i = 0; i < exe_len; i++) {
        if (exe[i] == 0) {
            return -3;
        }
    }

    char exe_buf[SCALES_MAX_EXE_LEN];
    memcpy(exe_buf, exe, exe_len);
    exe_buf[exe_len] = '\0';

    if (has_dotdot_segment(exe_buf)) {
        return -4;
    }
    if (!basename_is_allowlisted(exe_buf)) {
        return -5;
    }

    char resolved[PATH_MAX];
    if (realpath(exe_buf, resolved) == NULL) {
        return -6;
    }
    if (!basename_is_allowlisted(resolved)) {
        return -5;
    }

    if (argc < 1 || argc > SCALES_MAX_ARGS) {
        return -8;
    }
    if (argv_blob == NULL || argv_blob_len == 0 || argv_blob_len > SCALES_MAX_ARGV_BLOB) {
        return -9;
    }
    if (argv_blob[argv_blob_len - 1] != 0) {
        return -10;
    }
    if (mem_limit_bytes != 0 &&
        (mem_limit_bytes < SCALES_MIN_MEM_LIMIT_BYTES ||
         mem_limit_bytes > SCALES_MAX_MEM_LIMIT_BYTES)) {
        return -11;
    }

    const char *argv_ptrs[SCALES_MAX_ARGS + 1];
    size_t pos = 0;
    size_t parsed = 0;
    while (pos < argv_blob_len && parsed < argc) {
        argv_ptrs[parsed] = (const char *)(argv_blob + pos);
        while (pos < argv_blob_len && argv_blob[pos] != 0) {
            pos++;
        }
        if (pos >= argv_blob_len) {
            return -10;
        }
        pos++;
        parsed++;
    }
    if (parsed != argc || pos != argv_blob_len) {
        return -10;
    }
    if (strcmp(argv_ptrs[0], exe_buf) != 0) {
        return -12;
    }
    argv_ptrs[argc] = NULL;

    /* Pin target executable by fd (O_NOFOLLOW | O_CLOEXEC), verify regular ELF + exec mode. */
    int exec_fd = open(resolved, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (exec_fd < 0) {
        return -7;
    }
    struct stat st;
    if (fstat(exec_fd, &st) != 0 || !S_ISREG(st.st_mode) || (st.st_mode & 0111) == 0) {
        close(exec_fd);
        return -7;
    }
    uint8_t magic[4];
    ssize_t nr = pread(exec_fd, magic, 4, 0);
    if (nr != 4 || magic[0] != 0x7fu || magic[1] != 'E' || magic[2] != 'L' || magic[3] != 'F') {
        close(exec_fd);
        return -16;
    }

    /* Build scrubbed envp pointing into parent environ strings (zero malloc). */
    const char *clean_env[SCALES_MAX_ENV + 1];
    size_t env_n = 0;
    if (environ != NULL) {
        for (size_t e = 0; environ[e] != NULL && env_n < SCALES_MAX_ENV; e++) {
            if (!env_entry_is_dangerous(environ[e])) {
                clean_env[env_n++] = environ[e];
            }
        }
    }
    clean_env[env_n] = NULL;

    /* Prepare signal structures before fork() so child only calls async-signal-safe syscalls. */
    sigset_t empty_mask;
    sigemptyset(&empty_mask);
    struct sigaction sig_dfl;
    memset(&sig_dfl, 0, sizeof(sig_dfl));
    sig_dfl.sa_handler = SIG_DFL;

    struct rlimit rl;
    rl.rlim_cur = (rlim_t)mem_limit_bytes;
    rl.rlim_max = (rlim_t)mem_limit_bytes;

    pid_t pid = fork();
    if (pid < 0) {
        close(exec_fd);
        return -13;
    }
    if (pid == 0) {
        (void)sigaction(SIGPIPE, &sig_dfl, NULL);
        (void)sigprocmask(SIG_SETMASK, &empty_mask, NULL);
        if (mem_limit_bytes > 0) {
            if (setrlimit(RLIMIT_AS, &rl) != 0) {
                _exit(126);
            }
        }
        fexecve(exec_fd, (char *const *)argv_ptrs, (char *const *)clean_env);
        _exit(127);
    }

    close(exec_fd);

    int status = 0;
    pid_t wr;
    do {
        wr = waitpid(pid, &status, 0);
    } while (wr < 0 && errno == EINTR);

    if (wr < 0) {
        return -14;
    }
    if (WIFEXITED(status)) {
        return (int32_t)WEXITSTATUS(status);
    }
    if (WIFSIGNALED(status)) {
        return (int32_t)(128 + WTERMSIG(status));
    }
    return -15;
}
