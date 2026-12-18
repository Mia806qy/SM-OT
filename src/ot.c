#include "ot.h"
#include "io.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#define CHECK(x)                                                                                   \
    do {                                                                                           \
        if (!(x)) goto done;                                                                       \
    } while (0)
static int send_point(Socket fd, Curve *c, EC_POINT *p) {
    byte raw[POINT_LEN];
    return encode(c, p, raw) && put(fd, raw, POINT_LEN);
}
static EC_POINT *read_point(Socket fd, Curve *c) {
    byte raw[POINT_LEN];
    return get(fd, raw, POINT_LEN) ? decode(c, raw) : NULL;
}
static void release(EC_POINT **p, int n) {
    for (int i = 0; i < n; i++) EC_POINT_free(p[i]);
}
// 两端都检查公开点构成的候选公钥集合，排除重复点和无穷远点。
static int build(Curve *c, EC_POINT **C, EC_POINT **P, int n) {
    for (int i = 1; i < n; i++) {
        P[i] = subtract(c, C[i], P[0]);
        if (EC_POINT_is_at_infinity(c->group, P[i])) return 0;
        for (int j = 0; j < i; j++)
            if (EC_POINT_cmp(c->group, P[i], P[j], c->ctx) != 1) return 0;
    }
    return 1;
}
static int offer_round(Socket fd, Curve *c, int n, byte keys[][16]) {
    EC_POINT *C[MAX_N] = {0}, *P[MAX_N] = {0};
    byte box[BOX];
    int ok = 0;
    for (int i = 1; i < n; i++) {
        BIGNUM *r = scalar(c);
        C[i] = multiply(c, NULL, r);
        BN_clear_free(r);
        CHECK(send_point(fd, c, C[i]));
    }
    P[0] = read_point(fd, c);
    CHECK(P[0] && build(c, C, P, n));
    for (int i = 0; i < n; i++) {
        CHECK(wrap(c, P[i], keys[i], box) && put(fd, box, BOX));
    }
    ok = 1;
done:
    release(C, n);
    release(P, n);
    return ok;
}
// 接收端仅发出 P0。保留目标封装，全部交互结束后才解封。
static int choose_round(Socket fd, Curve *c, int n, int b, BIGNUM **secret, byte chosen[BOX]) {
    EC_POINT *C[MAX_N] = {0}, *P[MAX_N] = {0};
    byte box[BOX];
    int ok = 0;
    for (int i = 1; i < n; i++) {
        C[i] = read_point(fd, c);
        CHECK(C[i]);
        for (int j = 1; j < i; j++) CHECK(EC_POINT_cmp(c->group, C[i], C[j], c->ctx) == 1);
    }
    for (int tries = 0; tries < 8; tries++) {
        *secret = scalar(c);
        EC_POINT *X = multiply(c, NULL, *secret);
        P[0] = b ? subtract(c, C[b], X) : EC_POINT_dup(X, c->group);
        EC_POINT_free(X);
        if (P[0] && !EC_POINT_is_at_infinity(c->group, P[0]) && build(c, C, P, n)) break;
        release(P, n);
        memset(P, 0, sizeof P);
        BN_clear_free(*secret);
        *secret = NULL;
    }
    CHECK(P[0] && send_point(fd, c, P[0]));
    for (int i = 0; i < n; i++) {
        CHECK(get(fd, box, BOX));
        if (i == b) memcpy(chosen, box, BOX);
    }
    ok = 1;
done:
    release(C, n);
    release(P, n);
    return ok;
}
int sender(Socket fd, File *files, int n, int k) {
    if (n < 2 || n > MAX_N || k < 1 || k >= n) return 0;
    Curve c;
    curve_init(&c);
    byte keys[MAX_N][16];
    int ok = 0;
    for (int i = 0; i < n; i++) CHECK(files[i].size <= LIMIT && send_file(fd, &files[i], keys[i]));
    for (int i = 0; i < k; i++) CHECK(offer_round(fd, &c, n, keys));
    ok = 1;
done:
    OPENSSL_cleanse(keys, sizeof keys);
    curve_free(&c);
    return ok;
}
int receiver(Socket fd, File *files, int n, int k, const int *choices, byte *plain) {
    if (n < 2 || n > MAX_N || k < 1 || k >= n) return 0;
    int used[MAX_N] = {0}, ok = 0;
    for (int j = 0; j < k; j++) {
        int b = choices[j];
        if (b < 0 || b >= n || used[b]) return 0;
        used[b] = 1;
    }
    Curve c;
    curve_init(&c);
    byte *buf[MAX_N] = {0}, boxes[MAX_N][BOX], key[16];
    BIGNUM *x[MAX_N] = {0};
    size_t offset = 0;
    size_t total = 0;
    for (int i = 0; i < n; i++) {
        total += files[i].size;
        CHECK(total <= LIMIT);
        size_t len = files[i].size + EXTRA;
        buf[i] = malloc(len);
        CHECK(buf[i] && get(fd, buf[i], len));
    }
    for (int j = 0; j < k; j++) CHECK(choose_round(fd, &c, n, choices[j], &x[j], boxes[j]));
    // 交互结束后在接收进程内解密，仅按选择顺序输出明文。
    for (int j = 0; j < k; j++) {
        int b = choices[j];
        CHECK(unwrap(&c, x[j], boxes[j], key));
        CHECK(open_data(buf[b], files[b].size + EXTRA, key, plain + offset));
        offset += files[b].size;
    }
    ok = 1;
done:
    for (int i = 0; i < n; i++) {
        if (buf[i]) OPENSSL_cleanse(buf[i], files[i].size + EXTRA);
        free(buf[i]);
    }
    for (int j = 0; j < k; j++) BN_clear_free(x[j]);
    OPENSSL_cleanse(key, sizeof key);
    curve_free(&c);
    return ok;
}
