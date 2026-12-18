#define _DARWIN_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#include "ot.h"
#include <assert.h>
#include <fcntl.h>
#include <openssl/evp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

static void primitives(void) {
    byte key[16] = {0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
                    0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10};
    byte answer[16] = {0x68, 0x1e, 0xdf, 0x34, 0xd2, 0x06, 0x96, 0x5e,
                       0x86, 0xb3, 0xe9, 0x4f, 0x53, 0x6e, 0x42, 0x46};
    byte data[65] = {0}, ref[80];
    sm4_ctr(key, key, data, sizeof data);
    assert(!memcmp(data, answer, 16));
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int len;
    assert(EVP_EncryptInit_ex(ctx, EVP_sm4_ctr(), NULL, key, key));
    assert(EVP_EncryptUpdate(ctx, ref, &len, (byte[65]){0}, 65));
    assert(len == 65 && !memcmp(data, ref, 65));
    EVP_CIPHER_CTX_free(ctx);
    puts("PASS SM4 标准向量和 OpenSSL CTR 对照（65 字节）");
    Curve c;
    curve_init(&c);
    BIGNUM *x = scalar(&c), *wrong = scalar(&c);
    EC_POINT *p = multiply(&c, NULL, x);
    byte box[BOX], out[16];
    assert(wrap(&c, p, key, box) && unwrap(&c, x, box, out) && !memcmp(key, out, 16));
    assert(!unwrap(&c, wrong, box, out));
    // 独立按 C1 || C2 || C3 的固定位置验算，避免收发双方同时写错顺序。
    EC_POINT *u = decode(&c, box);
    assert(u);
    EC_POINT *shared = multiply(&c, u, x);
    byte point[65], z[68], hash[32], msg[80];
    assert(encode(&c, shared, point));
    memcpy(z, point + 1, 64);
    memcpy(z + 64, (byte[]){0, 0, 0, 1}, 4);
    assert(EVP_Digest(z, sizeof z, hash, NULL, EVP_sm3(), NULL));
    for (int i = 0; i < 16; i++) assert(box[65 + i] == (key[i] ^ hash[i]));
    memcpy(msg, point + 1, 32);
    memcpy(msg + 32, key, 16);
    memcpy(msg + 48, point + 33, 32);
    assert(EVP_Digest(msg, sizeof msg, hash, NULL, EVP_sm3(), NULL));
    assert(BOX == 113 && !memcmp(box + 81, hash, 32));
    EC_POINT_free(u);
    EC_POINT_clear_free(shared);
    box[65] ^= 1;
    assert(!unwrap(&c, x, box, out));
    box[65] ^= 1;
    box[81] ^= 1;
    assert(!unwrap(&c, x, box, out));
    box[81] ^= 1;
    box[0] = 0;
    assert(!unwrap(&c, x, box, out));
    EC_POINT_free(p);
    BN_clear_free(x);
    BN_clear_free(wrong);
    curve_free(&c);
    puts("PASS SM2 C1||C2||C3 排列、正确解封、错误私钥、C2/C3 篡改、非法点");
}
static void session(int n, int k, int *choices) {
    byte id[] = "OT test", bin[] = {0, 255, 0, 1};
    File files[] = {
        {"id", sizeof id - 1, id}, {"bin", 4, bin}, {"empty", 0, bin}, {"last", 1, bin}};
    int s[2], status;
    assert(!socketpair(AF_UNIX, SOCK_STREAM, 0, s));
    pid_t pid = fork();
    assert(pid >= 0);
    if (!pid) {
        close(s[0]);
        _exit(sender(s[1], files, n, k) ? 0 : 1);
    }
    close(s[1]);
    byte plain[64] = {0};
    assert(receiver(s[0], files, n, k, choices, plain));
    close(s[0]);
    assert(waitpid(pid, &status, 0) == pid && status == 0);
    size_t offset = 0;
    for (int j = 0; j < k; j++) {
        File *f = &files[choices[j]];
        assert(!memcmp(plain + offset, f->data, f->size));
        offset += f->size;
    }
    printf("PASS %d 选 %d，首选序号 %d，明文内容及顺序一致\n", n, k, choices[0] + 1);
}

static void file_test(void) {
    int s[2];
    byte data[] = {0, 255, 42}, key[16], buf[EXTRA + 3], out[3];
    File f = {"test", sizeof data, data};
    assert(!socketpair(AF_UNIX, SOCK_STREAM, 0, s));
    assert(send_file(s[0], &f, key) && get(s[1], buf, sizeof buf));
    close(s[0]);
    close(s[1]);
    key[0] ^= 1;
    assert(!open_data(buf, sizeof buf, key, out));
    key[0] ^= 1;
    buf[20] ^= 1;
    assert(!open_data(buf, sizeof buf, key, out));
    buf[20] ^= 1;
    assert(open_data(buf, sizeof buf, key, out) && !memcmp(data, out, sizeof out));
    puts("PASS 文件错钥、密文篡改、内存解密");
}
int main(void) {
    assert(!chdir("work"));
    primitives();
    file_test();
    session(2, 1, (int[]){0});
    session(2, 1, (int[]){1});
    session(4, 2, (int[]){2, 0});
    session(4, 3, (int[]){1, 2, 3});
    assert(!receiver(-1, NULL, 4, 2, (int[]){1, 1}, NULL));
    assert(!receiver(-1, NULL, 4, 1, (int[]){4}, NULL));
    assert(!sender(-1, NULL, 2, 2));
    puts("PASS 重复、越界、额度无效");
}
