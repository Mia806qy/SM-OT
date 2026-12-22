// 单个进程只连接一个 OT 对端。HTTP 套接字始终走本机明文通道。
#include "io.h"
#include <openssl/ssl.h>
#include <openssl/rand.h>
#include <stdio.h>
#include <string.h>
#ifndef _WIN32
#include <netinet/tcp.h>
#include <ifaddrs.h>
#endif

static SSL *tls;
static Socket peer = INVALID_SOCKET;
static unsigned char key[16];
static const char identity[] = "SM-OT-LAN-1";

static unsigned client_key(SSL *s, const char *hint, char *id, unsigned cap,
                           unsigned char *out, unsigned max) {
    (void)s; (void)hint;
    if (cap < sizeof identity || max < sizeof key) return 0;
    memcpy(id, identity, sizeof identity);
    memcpy(out, key, sizeof key);
    return sizeof key;
}

static unsigned server_key(SSL *s, const char *id, unsigned char *out, unsigned max) {
    (void)s;
    if (!id || strcmp(id, identity) || max < sizeof key) return 0;
    memcpy(out, key, sizeof key);
    return sizeof key;
}

static int handshake(Socket fd, int alice) {
    SSL_CTX *ctx = SSL_CTX_new(TLS_method());
    if (!ctx) return 0;
    SSL_CTX_set_psk_client_callback(ctx, client_key);
    SSL_CTX_set_psk_server_callback(ctx, server_key);
    int ok = SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION) &&
             SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION) &&
             SSL_CTX_set_num_tickets(ctx, 0) &&
             SSL_CTX_set_ciphersuites(ctx, "TLS_AES_128_GCM_SHA256");
    if (ok) tls = SSL_new(ctx);
    SSL_CTX_free(ctx);
    return tls && SSL_set_fd(tls, (int)fd) &&
           (alice ? SSL_accept(tls) : SSL_connect(tls)) == 1 && SSL_session_reused(tls);
}

static void timeout(Socket fd, int seconds) {
#ifdef _WIN32
    DWORD t = seconds * 1000;
#else
    struct timeval t = {.tv_sec = seconds};
#endif
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, (const char *)&t, sizeof t);
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, (const char *)&t, sizeof t);
}

static int ask(const char *prompt, char *buf, int len) {
    fputs(prompt, stdout);
    fflush(stdout);
    if (!fgets(buf, len, stdin)) return 0;
    buf[strcspn(buf, "\r\n")] = 0;
    return *buf != 0;
}

void lan_close(void) {
    OPENSSL_cleanse(key, sizeof key);
    SSL_free(tls);
    tls = NULL;
    if (peer != INVALID_SOCKET) closesocket(peer);
    peer = INVALID_SOCKET;
}

// 显式绑定发送方选定的网卡。配对码不进入命令行、浏览器和网络消息。
Socket lan_open(int alice, const char *ip) {
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons(8713)};
    if (inet_pton(AF_INET, ip, &addr.sin_addr) != 1 || !addr.sin_addr.s_addr) {
        puts("请输入发送方的 IPv4 地址。");
        return INVALID_SOCKET;
    }
    Socket fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd == INVALID_SOCKET) return INVALID_SOCKET;
    int one = 1;
    if (alice) {
#ifdef _WIN32
        setsockopt(fd, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char *)&one, sizeof one);
#else
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
#endif
        if (bind(fd, (void *)&addr, sizeof addr) || listen(fd, 1) || RAND_bytes(key, sizeof key) != 1) {
            puts("无法开始配对，请检查本机 IPv4 地址和 TCP 8713 端口。");
            closesocket(fd);
            return INVALID_SOCKET;
        }
        printf("发送方 %s:8713\n配对码：", ip);
        for (size_t i = 0; i < sizeof key; i++) printf("%02x", key[i]);
        puts("\n请私下把地址和配对码交给接收方，等待连接…");
        fflush(stdout);
        peer = accept(fd, NULL, NULL);
        closesocket(fd);
    } else {
        peer = fd;
        char code[80] = {0};
        size_t n = 0;
        int valid = ask("粘贴配对码：", code, sizeof code) && strlen(code) == 32 &&
                    OPENSSL_hexstr2buf_ex(key, sizeof key, &n, code, 0) && n == sizeof key;
        OPENSSL_cleanse(code, sizeof code);
        if (!valid || connect(fd, (void *)&addr, sizeof addr)) {
            puts(valid ? "连接失败，请检查地址、网络与发送端防火墙。" : "配对码应为 32 位十六进制字符。");
            lan_close();
            return INVALID_SOCKET;
        }
    }
    if (peer == INVALID_SOCKET) { lan_close(); return INVALID_SOCKET; }
    setsockopt(peer, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof one);
    timeout(peer, 10);
    if (!handshake(peer, alice)) {
        puts("配对失败，请双方重启局域网模式并使用新配对码。");
        lan_close();
        return INVALID_SOCKET;
    }
    OPENSSL_cleanse(key, sizeof key);
    timeout(peer, 600);
    return peer;
}

static void show_addresses(void) {
    puts("本机地址（请选择与接收方同一网络的 IPv4）：");
#ifdef _WIN32
    char host[256];
    struct addrinfo hints = {0}, *list = NULL;
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    if (gethostname(host, sizeof host) || getaddrinfo(host, NULL, &hints, &list)) return;
    for (struct addrinfo *it = list; it; it = it->ai_next) {
        struct sockaddr_in *a = (struct sockaddr_in *)it->ai_addr;
        printf("  %s\n", inet_ntoa(a->sin_addr));
    }
    freeaddrinfo(list);
#else
    struct ifaddrs *list;
    if (getifaddrs(&list)) return;
    for (struct ifaddrs *it = list; it; it = it->ifa_next) {
        if (!it->ifa_addr || it->ifa_addr->sa_family != AF_INET) continue;
        struct sockaddr_in *a = (struct sockaddr_in *)it->ifa_addr;
        if (ntohl(a->sin_addr.s_addr) != INADDR_LOOPBACK)
            printf("  %s  %s\n", it->ifa_name, inet_ntoa(a->sin_addr));
    }
    freeifaddrs(list);
#endif
}

int lan_menu(char ip[64]) {
    char role[16];
    if (!ask("局域网传输  1 发送  2 接收\n请选择：", role, sizeof role)) return -1;
    int alice = !strcmp(role, "1");
    if (!alice && strcmp(role, "2")) return -1;
    if (alice) show_addresses();
    if (!ask(alice ? "本机局域网 IPv4 地址：" : "发送方 IPv4 地址：", ip, 64)) return -1;
    return alice;
}

int transfer(Socket fd, void *buf, size_t n, int sending) {
    if (fd != peer) return raw_transfer(fd, buf, n, sending);
    unsigned char *p = buf;
    while (n) {
        size_t used = 0;
        if (!(sending ? SSL_write_ex(tls, p, n, &used) : SSL_read_ex(tls, p, n, &used)) || !used)
            return 0;
        p += used;
        n -= used;
    }
    return 1;
}
