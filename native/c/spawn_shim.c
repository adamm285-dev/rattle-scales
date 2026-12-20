/*
 * scales_spawn_wait: minimal, audited Linux process spawn shim for scales-native.
 *
 * Why this exists:
 *   Rattle's std::os::linux intentionally refuses fork/execve/wait4 as pure
 *   syscalls (compiler/backend/refinement/model/process/src/Refusals.antt).
 *   scales_core and scales_sha256 remain 100% zero-FFI and 0-axiom proved;
 *   only this single C translation unit handles sealed-memfd load + SHA-256
 *   pinning + fork + fexecve + waitpid.
 *
 * Security and Rattle FFI invariants obeyed:
 *   1. Stack usage stays under ~24 KiB (well below Rattle's 100 KiB
 *      --foreign-stack guard); zero direct malloc/alloca/VLA in this shim
 *      (note: glibc realpath() may use internal scratch memory for paths > 1 KiB).
 *   2. Rejects relative paths, embedded NULs, ".." segments, non-regular or
 *      non-executable files, non-ELF files (blocks #!/bin/sh scripts), and
 *      symlinks resolving outside the basename allowlist.
 *   3. Hardcoded C-level basename allowlist ("rattle" or "antt-core") on BOTH
 *      the requested path and the canonical realpath() target.
 *   4. Eliminates ALL hash-to-exec and in-place-write TOCTOU by opening the
 *      canonical path once with O_RDONLY | O_NOFOLLOW | O_CLOEXEC, streaming
 *      its bytes into a memfd_create(MFD_CLOEXEC | MFD_ALLOW_SEALING) while
 *      checking ELF magic and computing FIPS 180-4 SHA-256, applying
 *      F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL, verifying
 *      the optional 64-hex SHA-256 pin in constant time, and executing via
 *      fexecve(memfd, ...).
 *   5. Scrubs all LD_* and MALLOC_* env vars plus GLIBC_TUNABLES, GCONV_PATH,
 *      LOCPATH, NLSPATH, HOSTALIASES, RES_OPTIONS, BASH_ENV, ENV, and IFS;
 *      fails closed instead of truncating if environ exceeds SCALES_MAX_ENV.
 *   6. Saves/restores SIGCHLD around fork()+waitpid() in parent; in child,
 *      resets SIGPIPE and SIGCHLD to SIG_DFL and unblocks all signals per
 *      compiler/backend/abi/ffi/README.md, applies bounded RLIMIT_AS, calls
 *      fexecve(), and ALWAYS terminates via _exit().
 *   7. Parent closes memfd, loops waitpid() across EINTR, and returns
 *      normalized status (0..255 on exit/signal, negative code on rejection).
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
#include <sys/mman.h>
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
#define SCALES_MAX_EXE_BYTES (512ULL * 1024ULL * 1024ULL)
#define SCALES_MIN_MEM_LIMIT_BYTES (512ULL * 1024ULL * 1024ULL)
#define SCALES_MAX_MEM_LIMIT_BYTES (16ULL * 1024ULL * 1024ULL * 1024ULL * 1024ULL)
#define SCALES_COPY_BUF_BYTES 4096u

typedef struct {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t buf[64];
    size_t buflen;
} scales_sha256_ctx;

static const uint32_t SCALES_SHA256_K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
    0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
    0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
    0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
    0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
};

static inline uint32_t sha_rotr(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32u - n));
}

static void sha256_transform(scales_sha256_ctx *ctx, const uint8_t block[64]) {
    uint32_t w[64];
    for (size_t i = 0; i < 16; i++) {
        w[i] = ((uint32_t)block[i * 4] << 24)
             | ((uint32_t)block[i * 4 + 1] << 16)
             | ((uint32_t)block[i * 4 + 2] << 8)
             | ((uint32_t)block[i * 4 + 3]);
    }
    for (size_t i = 16; i < 64; i++) {
        uint32_t s0 = sha_rotr(w[i - 15], 7) ^ sha_rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = sha_rotr(w[i - 2], 17) ^ sha_rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = ctx->state[0], b = ctx->state[1], c = ctx->state[2], d = ctx->state[3];
    uint32_t e = ctx->state[4], f = ctx->state[5], g = ctx->state[6], h = ctx->state[7];
    for (size_t i = 0; i < 64; i++) {
        uint32_t s1 = sha_rotr(e, 6) ^ sha_rotr(e, 11) ^ sha_rotr(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + s1 + ch + SCALES_SHA256_K[i] + w[i];
        uint32_t s0 = sha_rotr(a, 2) ^ sha_rotr(a, 13) ^ sha_rotr(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = s0 + maj;
        h = g; g = f; f = e; e = d + temp1;
        d = c; c = b; b = a; a = temp1 + temp2;
    }
    ctx->state[0] += a; ctx->state[1] += b; ctx->state[2] += c; ctx->state[3] += d;
    ctx->state[4] += e; ctx->state[5] += f; ctx->state[6] += g; ctx->state[7] += h;
}

static void sha256_init(scales_sha256_ctx *ctx) {
    ctx->state[0] = 0x6a09e667u; ctx->state[1] = 0xbb67ae85u;
    ctx->state[2] = 0x3c6ef372u; ctx->state[3] = 0xa54ff53au;
    ctx->state[4] = 0x510e527fu; ctx->state[5] = 0x9b05688cu;
    ctx->state[6] = 0x1f83d9abu; ctx->state[7] = 0x5be0cd19u;
    ctx->bitlen = 0;
    ctx->buflen = 0;
}

static void sha256_update(scales_sha256_ctx *ctx, const uint8_t *data, size_t len) {
    for (size_t i = 0; i < len; i++) {
        ctx->buf[ctx->buflen++] = data[i];
        if (ctx->buflen == 64) {
            sha256_transform(ctx, ctx->buf);
            ctx->bitlen += 512ULL;
            ctx->buflen = 0;
        }
    }
}

static void sha256_final_hex(scales_sha256_ctx *ctx, uint8_t out_hex[64]) {
    static const uint8_t HEX[16] = "0123456789abcdef";
    uint64_t total_bits = ctx->bitlen + ((uint64_t)ctx->buflen * 8ULL);
    ctx->buf[ctx->buflen++] = 0x80u;
    if (ctx->buflen > 56) {
        while (ctx->buflen < 64) {
            ctx->buf[ctx->buflen++] = 0;
        }
        sha256_transform(ctx, ctx->buf);
        ctx->buflen = 0;
    }
    while (ctx->buflen < 56) {
        ctx->buf[ctx->buflen++] = 0;
    }
    for (int j = 0; j < 8; j++) {
        ctx->buf[56 + j] = (uint8_t)((total_bits >> (56 - j * 8)) & 0xffu);
    }
    sha256_transform(ctx, ctx->buf);
    for (size_t i = 0; i < 8; i++) {
        uint32_t v = ctx->state[i];
        for (int shift = 28, k = 0; k < 8; shift -= 4, k++) {
            out_hex[i * 8 + (size_t)k] = HEX[(v >> shift) & 0xfu];
        }
    }
}

static int is_lower_hex64(const uint8_t *buf, size_t len) {
    if (buf == NULL || len != 64) {
        return 0;
    }
    for (size_t i = 0; i < 64; i++) {
        uint8_t c = buf[i];
        int ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
        if (!ok) {
            return 0;
        }
    }
    return 1;
}

static int ct_eq64(const uint8_t a[64], const uint8_t b[64]) {
    uint8_t diff = 0;
    for (size_t i = 0; i < 64; i++) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff == 0;
}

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
    if (strncmp(entry, "LD_", 3) == 0 || strncmp(entry, "MALLOC_", 7) == 0) {
        return 1;
    }
    static const char *const blocked[] = {
        "GLIBC_TUNABLES=",
        "GCONV_PATH=",
        "LOCPATH=",
        "NLSPATH=",
        "HOSTALIASES=",
        "RES_OPTIONS=",
        "BASH_ENV=",
        "ENV=",
        "IFS=",
    };
    for (size_t i = 0; i < sizeof(blocked) / sizeof(blocked[0]); i++) {
        size_t len = strlen(blocked[i]);
        if (strncmp(entry, blocked[i], len) == 0) {
            return 1;
        }
    }
    return 0;
}

static int write_all_fd(int fd, const uint8_t *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t nw = write(fd, buf + off, len - off);
        if (nw < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (nw == 0) {
            return -1;
        }
        off += (size_t)nw;
    }
    return 0;
}

int32_t scales_spawn_wait(
    const uint8_t *exe,
    size_t exe_len,
    const uint8_t *argv_blob,
    size_t argv_blob_len,
    size_t argc,
    uint64_t mem_limit_bytes,
    const uint8_t *expected_sha256,
    size_t expected_sha256_len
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
    if (expected_sha256_len != 0 && !is_lower_hex64(expected_sha256, expected_sha256_len)) {
        return -18;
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

    /* Open canonical executable once (O_NOFOLLOW | O_CLOEXEC), stream into sealed memfd, verify ELF + SHA-256. */
    int src_fd = open(resolved, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (src_fd < 0) {
        return -7;
    }
    struct stat st;
    if (fstat(src_fd, &st) != 0 || !S_ISREG(st.st_mode) || (st.st_mode & 0111) == 0 ||
        st.st_size < 4 || (uint64_t)st.st_size > SCALES_MAX_EXE_BYTES) {
        close(src_fd);
        return -7;
    }

    int exec_fd = memfd_create("scales_exec", MFD_CLOEXEC | MFD_ALLOW_SEALING);
    if (exec_fd < 0) {
        close(src_fd);
        return -20;
    }

    scales_sha256_ctx sha_ctx;
    sha256_init(&sha_ctx);
    uint8_t io_buf[SCALES_COPY_BUF_BYTES];
    uint8_t magic[4] = {0, 0, 0, 0};
    uint64_t total_copied = 0;

    for (;;) {
        ssize_t nr = read(src_fd, io_buf, sizeof(io_buf));
        if (nr < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(src_fd);
            close(exec_fd);
            return -7;
        }
        if (nr == 0) {
            break;
        }
        size_t chunk = (size_t)nr;
        if (total_copied + (uint64_t)chunk > SCALES_MAX_EXE_BYTES) {
            close(src_fd);
            close(exec_fd);
            return -7;
        }
        if (total_copied < 4) {
            size_t need = (size_t)(4 - total_copied);
            size_t take = chunk < need ? chunk : need;
            memcpy(magic + total_copied, io_buf, take);
        }
        if (write_all_fd(exec_fd, io_buf, chunk) != 0) {
            close(src_fd);
            close(exec_fd);
            return -20;
        }
        if (expected_sha256_len == 64) {
            sha256_update(&sha_ctx, io_buf, chunk);
        }
        total_copied += (uint64_t)chunk;
    }
    close(src_fd);

    if (total_copied < 4 || magic[0] != 0x7fu || magic[1] != 'E' || magic[2] != 'L' || magic[3] != 'F') {
        close(exec_fd);
        return -16;
    }

    if (fcntl(exec_fd, F_ADD_SEALS, F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE | F_SEAL_SEAL) != 0) {
        close(exec_fd);
        return -20;
    }

    if (expected_sha256_len == 64) {
        uint8_t actual_hex[64];
        sha256_final_hex(&sha_ctx, actual_hex);
        if (!ct_eq64(actual_hex, expected_sha256)) {
            close(exec_fd);
            return -17;
        }
    }

    /* Build scrubbed envp pointing into parent environ strings (zero malloc, fail closed on overflow). */
    const char *clean_env[SCALES_MAX_ENV + 1];
    size_t env_n = 0;
    if (environ != NULL) {
        for (size_t e = 0; environ[e] != NULL; e++) {
            if (!env_entry_is_dangerous(environ[e])) {
                if (env_n >= SCALES_MAX_ENV) {
                    close(exec_fd);
                    return -19;
                }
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

    struct sigaction prev_sigchld;
    int saved_sigchld = (sigaction(SIGCHLD, &sig_dfl, &prev_sigchld) == 0);

    struct rlimit rl;
    rl.rlim_cur = (rlim_t)mem_limit_bytes;
    rl.rlim_max = (rlim_t)mem_limit_bytes;

    pid_t pid = fork();
    if (pid < 0) {
        close(exec_fd);
        if (saved_sigchld) {
            (void)sigaction(SIGCHLD, &prev_sigchld, NULL);
        }
        return -13;
    }
    if (pid == 0) {
        (void)sigaction(SIGPIPE, &sig_dfl, NULL);
        (void)sigaction(SIGCHLD, &sig_dfl, NULL);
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

    if (saved_sigchld) {
        (void)sigaction(SIGCHLD, &prev_sigchld, NULL);
    }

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
