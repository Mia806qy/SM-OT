#pragma once
#include "io.h"
#include <openssl/ec.h>
#include <stddef.h>
#include <stdint.h>
typedef unsigned char byte;
enum {
    MAX_N = 32,
    LIMIT = 32 * 1024 * 1024,
    POINT_LEN = 65,
    C2_OFFSET = POINT_LEN,
    C3_OFFSET = C2_OFFSET + 16,
    BOX = C3_OFFSET + 32,
    EXTRA = 52
};
typedef struct {
    char name[256];
    uint32_t size;
    byte *data;
} File;
typedef struct {
    EC_GROUP *group;
    BN_CTX *ctx;
} Curve;

// SM4 与 SM2 密钥封装
void sm4_ctr(const byte key[16], const byte iv[16], byte *data, size_t len);
void curve_init(Curve *c);
void curve_free(Curve *c);
BIGNUM *scalar(Curve *c);
EC_POINT *multiply(Curve *c, const EC_POINT *p, const BIGNUM *x);
EC_POINT *subtract(Curve *c, const EC_POINT *a, const EC_POINT *b);
int encode(Curve *c, const EC_POINT *p, byte out[POINT_LEN]);
EC_POINT *decode(Curve *c, const byte in[POINT_LEN]);
int wrap(Curve *c, const EC_POINT *pub, const byte key[16], byte box[BOX]);
int unwrap(Curve *c, const BIGNUM *x, const byte box[BOX], byte key[16]);

// 文件密文为 SOT1 + IV + 密文 + HMAC，共增加 52 字节。
int send_file(Socket fd, File *f, byte key[16]);
int open_data(byte *buf, size_t n, const byte key[16], byte *plain);

// 每次授权仅执行 k 轮选择。
int sender(Socket fd, File *files, int n, int k);
int receiver(Socket fd, File *files, int n, int k, const int *choices, byte *plain);
int decrypt_file(const char *path, const char *keypath, const char *dest);

// 本地页面与请求路由
void handle(Socket fd, int port);
void reply(Socket fd, int code, const char *type, void *data, size_t size);
void msg(Socket fd, int code, const char *s);
void dispatch(Socket fd, int port, const char *path, byte *body, size_t len);

// 系统目录选择与明文保存
void choose_folder(Socket fd);
int valid_folder(const byte *id);
int save_selected(const char *name, const byte *data, size_t size, char out[256]);
int save(const char *path, const void *buf, size_t n);
