// 基准程序只在 make bench 时编译，统计独立进程中的算法耗时和套接字字节数。
#define _POSIX_C_SOURCE 200809L
#include "ot.h"
#include <openssl/crypto.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

enum { WARMUP = 3, RUNS = 20, KIB = 1024 };
typedef struct {
    int n, k, bytes;
} Case;
typedef struct {
    uint64_t tx, rx, sm2, sm4;
    unsigned calls2, calls4;
} Stats;
static Stats stats;
static uint64_t now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000000000 + t.tv_nsec;
}
void bench_io(int sending, int bytes) {
    if (sending)
        stats.tx += bytes;
    else
        stats.rx += bytes;
}

// 只有 sm2.c、sm4.c 在测试构建中重命名实现，下面的计时函数直接调用原实现。
int real_wrap(Curve *, const EC_POINT *, const byte *, byte *);
int real_unwrap(Curve *, const BIGNUM *, const byte *, byte *);
void real_ctr(const byte *, const byte *, byte *, size_t);
int wrap(Curve *c, const EC_POINT *p, const byte key[16], byte box[BOX]) {
    uint64_t t = now();
    int ok = real_wrap(c, p, key, box);
    stats.sm2 += now() - t;
    stats.calls2++;
    return ok;
}
int unwrap(Curve *c, const BIGNUM *x, const byte box[BOX], byte key[16]) {
    uint64_t t = now();
    int ok = real_unwrap(c, x, box, key);
    stats.sm2 += now() - t;
    stats.calls2++;
    return ok;
}
void sm4_ctr(const byte key[16], const byte iv[16], byte *data, size_t len) {
    uint64_t t = now();
    real_ctr(key, iv, data, len);
    stats.sm4 += now() - t;
    stats.calls4++;
}

static int group(const char *label, const Case *cases, int count) {
    File files[MAX_N] = {0};
    int choices[MAX_N], s[2], status;
    int maxn = 0, size = 0;
    for (int i = 0; i < count; i++) {
        if (cases[i].n > maxn) maxn = cases[i].n;
        if (cases[i].bytes > size) size = cases[i].bytes;
    }
    byte *data = malloc((size_t)maxn * size), *plain = malloc((size_t)maxn * size);
    if (!data || !plain || socketpair(AF_UNIX, SOCK_STREAM, 0, s)) return 0;
    for (int i = 0; i < maxn; i++) {
        files[i].data = data + (size_t)i * size;
        memset(files[i].data, i + 1, size);
        choices[i] = i;
    }
    fflush(stdout);
    pid_t pid = fork();
    if (pid < 0) return 0;
    if (!pid) {
        close(s[0]);
        byte index;
        while (get(s[1], &index, 1)) {
            Case a = cases[index];
            for (int i = 0; i < a.n; i++)
                files[i].size = a.bytes;
            stats = (Stats){0};
            if (!sender(s[1], files, a.n, a.k)) _exit(1);
            Stats report = stats;
            if (!put(s[1], &report, sizeof report)) _exit(1);
        }
        _exit(0);
    }
    close(s[1]);
    for (int run = 0; run < WARMUP + RUNS; run++) {
        for (int pos = 0; pos < count; pos++) {
            byte index = (run + pos) % count;
            Case a = cases[index];
            int n = a.n, k = a.k;
            unsigned un = n, uk = k;
            for (int i = 0; i < n; i++)
                files[i].size = a.bytes;
            memset(plain, 0, (size_t)k * a.bytes);
            Stats alice;
            uint64_t start = now();
            if (!put(s[0], &index, 1)) return 0;
            stats = (Stats){0};
            if (!receiver(s[0], files, n, k, choices, plain)) return 0;
            Stats bob = stats;
            if (!get(s[0], &alice, sizeof alice)) return 0;
            uint64_t elapsed = now() - start;
            for (int i = 0; i < k; i++)
                if (memcmp(plain + (size_t)i * a.bytes, files[i].data, a.bytes)) return 0;
            unsigned ab = n * (a.bytes + 52) + k * ((n - 1) * 65 + n * 113), ba = k * 65;
            if (alice.tx != bob.rx || alice.rx != bob.tx || alice.tx != ab || bob.tx != ba ||
                alice.calls2 != un * uk || alice.calls4 != un || bob.calls2 != uk ||
                bob.calls4 != uk)
                return 0;
            printf("%s,%s,%d,%d,%d,%d,%d,%.6f,%.6f,%.6f,%.6f,%.6f,%u,%u,%u,%u,%llu,%llu,%llu,%llu,%"
                   "u,%u,OK\n",
                   label, run < WARMUP ? "warmup" : "measure",
                   run < WARMUP ? run + 1 : run - WARMUP + 1, pos + 1, n, k, a.bytes, elapsed / 1e6,
                   alice.sm2 / 1e6, bob.sm2 / 1e6, alice.sm4 / 1e6, bob.sm4 / 1e6, alice.calls2,
                   bob.calls2, alice.calls4, bob.calls4, (unsigned long long)alice.tx,
                   (unsigned long long)bob.rx, (unsigned long long)bob.tx,
                   (unsigned long long)alice.rx, ab, ba);
        }
        fflush(stdout);
    }
    close(s[0]);
    free(plain);
    free(data);
    fprintf(stderr, "%s: %d configurations, %d warmups + %d trials each\n", label, count, WARMUP,
            RUNS);
    return waitpid(pid, &status, 0) == pid && status == 0;
}

int main(void) {
    const Case by_k[] = {{4, 1, 10240}, {4, 2, 10240}, {4, 3, 10240}};
    const Case large_k[] = {
        {16, 1, 10240}, {16, 2, 10240}, {16, 4, 10240}, {16, 8, 10240}, {16, 12, 10240}};
    const Case by_n[] = {
        {2, 1, 10240}, {4, 1, 10240}, {8, 1, 10240}, {16, 1, 10240}, {32, 1, 10240}};
    const Case by_size[] = {
        {4, 2, KIB}, {4, 2, 10 * KIB}, {4, 2, 100 * KIB}, {4, 2, 1024 * KIB}, {4, 2, 5120 * KIB}};
    fprintf(stderr, "%s\n", OpenSSL_version(OPENSSL_VERSION));
    puts("group,phase,trial,position,n,k,bytes_per_file,elapsed_ms,wrap_ms,unwrap_ms,ctr_enc_ms,"
         "ctr_dec_ms,wraps,unwraps,encryptions,decryptions,alice_tx,bob_rx,bob_tx,alice_rx,"
         "expected_ab,expected_ba,check");
    return !(group("k", by_k, 3) && group("k16", large_k, 5) && group("n", by_n, 5) &&
             group("size", by_size, 5));
}
