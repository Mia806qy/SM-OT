#include "ot.h"
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <stdlib.h>
#include <string.h>

void curve_init(Curve *c) {
    c->group = EC_GROUP_new_by_curve_name(NID_sm2);
    c->ctx = BN_CTX_new();
    if (!c->group || !c->ctx) abort();
}
void curve_free(Curve *c) {
    EC_GROUP_free(c->group);
    BN_CTX_free(c->ctx);
}
BIGNUM *scalar(Curve *c) {
    BIGNUM *x = BN_new();
    do {
        if (!x || !BN_priv_rand_range(x, EC_GROUP_get0_order(c->group))) abort();
    } while (BN_is_zero(x));
    return x;
}
// p 为空表示使用基点 G。
EC_POINT *multiply(Curve *c, const EC_POINT *p, const BIGNUM *x) {
    EC_POINT *q = EC_POINT_new(c->group);
    if (!q || !EC_POINT_mul(c->group, q, p ? NULL : x, p, p ? x : NULL, c->ctx)) abort();
    return q;
}
EC_POINT *subtract(Curve *c, const EC_POINT *a, const EC_POINT *b) {
    EC_POINT *r = EC_POINT_dup(b, c->group);
    if (!r || !EC_POINT_invert(c->group, r, c->ctx) || !EC_POINT_add(c->group, r, a, r, c->ctx))
        abort();
    return r;
}
int encode(Curve *c, const EC_POINT *p, byte out[POINT_LEN]) {
    return EC_POINT_point2oct(c->group, p, POINT_CONVERSION_UNCOMPRESSED, out, POINT_LEN, c->ctx) ==
           POINT_LEN;
}
EC_POINT *decode(Curve *c, const byte in[POINT_LEN]) {
    EC_POINT *p = EC_POINT_new(c->group);
    if (!p || in[0] != 4 || !EC_POINT_oct2point(c->group, p, in, POINT_LEN, c->ctx) ||
        EC_POINT_is_at_infinity(c->group, p) || EC_POINT_is_on_curve(c->group, p, c->ctx) != 1) {
        EC_POINT_free(p);
        return NULL;
    }
    return p;
}
static void sm3(const byte *p, size_t n, byte *out) {
    if (!EVP_Digest(p, n, out, NULL, EVP_sm3(), NULL)) abort();
}
// 明文固定为 128 位文件密钥，因此 KDF 只需一轮 SM3(x2 || y2 || 00000001)。
static int derive(Curve *c, const EC_POINT *p, const BIGNUM *x, byte xy[69], byte mask[32]) {
    EC_POINT *shared = multiply(c, p, x);
    int ok = encode(c, shared, xy);
    EC_POINT_clear_free(shared);
    if (!ok) return 0;
    memcpy(xy + 65, "\0\0\0\1", 4);
    sm3(xy + 1, 68, mask);
    return CRYPTO_memcmp(mask, (byte[16]){0}, 16) != 0;
}
static void digest(const byte *xy, const byte *key, byte *out) {
    byte m[80];
    memcpy(m, xy + 1, 32);
    memcpy(m + 32, key, 16);
    memcpy(m + 48, xy + 33, 32);
    sm3(m, sizeof m, out);
    OPENSSL_cleanse(m, sizeof m);
}
// 第 8 讲第 48 页。依次存放 C1 = rG、C2 = M xor KDF(rP)、C3 = SM3(x2 || M || y2)。
int wrap(Curve *c, const EC_POINT *pub, const byte key[16], byte box[BOX]) {
    byte xy[69], mask[32];
    int ok;
    do {
        BIGNUM *r = scalar(c);
        EC_POINT *u = multiply(c, NULL, r);
        ok = encode(c, u, box) && derive(c, pub, r, xy, mask);
        EC_POINT_free(u);
        BN_clear_free(r);
    } while (!ok);
    for (int i = 0; i < 16; i++) box[C2_OFFSET + i] = key[i] ^ mask[i];
    digest(xy, key, box + C3_OFFSET);
    OPENSSL_cleanse(xy, sizeof xy);
    OPENSSL_cleanse(mask, sizeof mask);
    return 1;
}
int unwrap(Curve *c, const BIGNUM *x, const byte box[BOX], byte key[16]) {
    byte xy[69], mask[32], tag[32], tmp[16];
    EC_POINT *u = decode(c, box);
    int ok = u && derive(c, u, x, xy, mask);
    if (ok) {
        for (int i = 0; i < 16; i++) tmp[i] = box[C2_OFFSET + i] ^ mask[i];
        digest(xy, tmp, tag);
        ok = CRYPTO_memcmp(tag, box + C3_OFFSET, 32) == 0;
        if (ok) memcpy(key, tmp, 16);
    }
    EC_POINT_free(u);
    OPENSSL_cleanse(tmp, sizeof tmp);
    OPENSSL_cleanse(xy, sizeof xy);
    OPENSSL_cleanse(mask, sizeof mask);
    return ok;
}
