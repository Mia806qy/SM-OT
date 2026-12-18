#include "io.h"
#include "ot.h"
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#define CHECK(x)                                                                                   \
    do {                                                                                           \
        if (!(x)) goto done;                                                                       \
    } while (0)
enum { HEADER = 20, TAG = 32 };

static int mac(const byte key[16], const byte *buf, size_t len, byte tag[TAG]) {
    byte auth[32];
    int ok = HMAC(EVP_sm3(), key, 16, (const byte *)"OT-file-MAC", 11, auth, NULL) &&
             HMAC(EVP_sm3(), auth, 32, buf, len, tag, NULL);
    OPENSSL_cleanse(auth, sizeof auth);
    return ok;
}
int save(const char *path, const void *buf, size_t n) {
#ifdef _WIN32
    wchar_t name[4608];
    if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path, -1, name, 4608)) return 0;
    FILE *f = _wfopen(name, L"wbx");
#else
    FILE *f = fopen(path, "wbx");
#endif
    if (!f) return 0;
    int ok = fwrite(buf, 1, n, f) == n;
    if (fclose(f) != 0) ok = 0;
    if (!ok) {
#ifdef _WIN32
        _wunlink(name);
#else
        unlink(path);
#endif
    }
    return ok;
}
int open_data(byte *buf, size_t n, const byte key[16], byte *plain) {
    byte tag[TAG];
    if (n < EXTRA || memcmp(buf, "SOT1", 4) || !mac(key, buf, n - TAG, tag) ||
        CRYPTO_memcmp(tag, buf + n - TAG, TAG))
        return 0;
    sm4_ctr(key, buf + 4, buf + HEADER, n - EXTRA);
    memmove(plain, buf + HEADER, n - EXTRA);
    return 1;
}
int decrypt_file(const char *path, const char *keypath, const char *dest) {
    byte key[16], *buf = NULL;
    int ok = 0;
    FILE *f = fopen(keypath, "rb");
    CHECK(f && fread(key, 1, 16, f) == 16 && fgetc(f) == EOF);
    fclose(f);
    f = fopen(path, "rb");
    CHECK(f && !fseek(f, 0, SEEK_END));
    long n = ftell(f);
    CHECK(n >= EXTRA && n <= LIMIT + EXTRA);
    rewind(f);
    buf = malloc(n);
    CHECK(buf && fread(buf, 1, n, f) == (size_t)n);
    ok = open_data(buf, n, key, buf) && save(dest, buf, n - EXTRA);
done:
    if (f) fclose(f);
    if (buf) OPENSSL_cleanse(buf, n);
    free(buf);
    OPENSSL_cleanse(key, sizeof key);
    return ok;
}
int send_file(Socket fd, File *f, byte key[16]) {
    size_t n = f->size + EXTRA;
    byte *buf = malloc(n);
    int ok = 0;
    CHECK(buf && RAND_priv_bytes(key, 16) && RAND_bytes(buf + 4, 16));
    memcpy(buf, "SOT1", 4);
    memcpy(buf + HEADER, f->data, f->size);
    sm4_ctr(key, buf + 4, buf + HEADER, f->size);
    CHECK(mac(key, buf, n - TAG, buf + n - TAG));
    ok = put(fd, buf, n);
done:
    free(buf);
    return ok;
}
