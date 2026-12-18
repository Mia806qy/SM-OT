#define _POSIX_C_SOURCE 200809L
#include "ot.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
void reply(Socket fd, int code, const char *type, void *data, size_t size) {
    char h[512];
    int len = snprintf(h, sizeof h,
                       "HTTP/1.1 %d %s\r\nContent-Type: %s\r\n"
                       "Content-Length: %zu\r\nConnection: close\r\nCache-Control: no-store\r\n"
                       "X-Frame-Options: DENY\r\nX-Content-Type-Options: nosniff\r\n\r\n",
                       code, code == 200 ? "OK" : "Error", type, size);
    if (put(fd, h, len)) put(fd, data, size);
}
void msg(Socket fd, int code, const char *s) {
    reply(fd, code, "text/plain; charset=utf-8", (void *)s, strlen(s));
}
static void page(Socket fd) {
    FILE *f = fopen("index.html", "rb");
    if (!f) {
        msg(fd, 400, "请在项目目录运行");
        return;
    }
    char html[65536];
    size_t n = fread(html, 1, sizeof html, f);
    fclose(f);
    reply(fd, 200, "text/html; charset=utf-8", html, n);
}
void handle(Socket fd, int port) {
#ifdef _WIN32
    DWORD tv = 15000;
#else
    struct timeval tv = {.tv_sec = 15};
#endif
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv, sizeof tv);
    char h[8193] = {0}, path[64], method[12], host[64];
    size_t i = 0;
    for (; i < 8192; i++) {
        if (!get(fd, h + i, 1)) return;
        if (i >= 3 && !memcmp(h + i - 3, "\r\n\r\n", 4)) break;
    }
    if (i == 8192 || sscanf(h, "%11s %63s", method, path) != 2) return;
    snprintf(host, sizeof host, "127.0.0.1:%d", port);
    int valid = 0, custom = 0;
    size_t len = 0;
    char *line = strtok(h, "\r\n");
    while (line && (line = strtok(NULL, "\r\n"))) {
        if (!strncasecmp(line, "Host: ", 6)) valid = !strcmp(line + 6, host);
        if (!strcasecmp(line, "X-OT: 1")) custom = 1;
        if (!strncasecmp(line, "Content-Length: ", 16)) len = strtoul(line + 16, NULL, 10);
    }
    if (!valid) {
        msg(fd, 403, "Host 无效");
        return;
    }
    if (!strcmp(method, "GET") && !strcmp(path, "/")) {
        page(fd);
        return;
    }
    if (!custom || strcmp(method, "POST") || len > LIMIT + 9000) {
        msg(fd, 400, "请求无效");
        return;
    }
    byte *body = malloc(len + 1);
    if (!body || !get(fd, body, len)) {
        free(body);
        return;
    }
    dispatch(fd, port, path, body, len);
    OPENSSL_cleanse(body, len);
    free(body);
}
