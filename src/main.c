#define _DARWIN_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#include "io.h"
#include "ot.h"
#include <locale.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static Socket channel;
static int active, lan;
static File files[MAX_N];
static byte counts[2];
static Socket listener(int p) {
    Socket fd = socket(AF_INET, SOCK_STREAM, 0);
    int one = 1;
    struct sockaddr_in a = {
        .sin_family = AF_INET, .sin_port = htons(p), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
#ifdef _WIN32
    setsockopt(fd, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char *)&one, sizeof one);
#else
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
#endif
    if (bind(fd, (void *)&a, sizeof a) || listen(fd, 8)) {
        perror("无法启动本机端口");
        exit(1);
    }
    return fd;
}
// 上传格式为 n,k，随后逐项为名字长度、名字、4 字节大端长度和文件内容。
static int valid_name(const char *name, size_t len) {
    if (!len || len > 240 || (len == 1 && name[0] == '.') ||
        (len == 2 && !memcmp(name, "..", 2))) return 0;
    for (size_t j = 0; j < len; j++)
        if ((unsigned char)name[j] < 32 || strchr(":*?\"<>|/\\", name[j])) return 0;
    return 1;
}
static int parse(byte *p, size_t len) {
    if (len < 2) return 0;
    int n = p[0], k = p[1];
    if (n < 2 || n > MAX_N || k < 1 || k >= n) return 0;
    memcpy(counts, p, 2);
    p += 2;
    len -= 2;
    size_t total = 0;
    for (int i = 0; i < n; i++) {
        if (!len) return 0;
        size_t l = *p++;
        len--;
        if (len < l + 4 || !valid_name((char *)p, l)) return 0;
        memset(files[i].name, 0, sizeof files[i].name);
        memcpy(files[i].name, p, l);
        files[i].name[l] = 0;
        uint32_t sz;
        memcpy(&sz, p + l, 4);
        files[i].size = ntohl(sz);
        p += l + 4;
        len -= l + 4;
        total += files[i].size;
        if (total > LIMIT || len < files[i].size) return 0;
        files[i].data = p;
        p += files[i].size;
        len -= files[i].size;
    }
    return len == 0;
}
static void offer(Socket fd, byte *body, size_t len) {
    if (!parse(body, len)) {
        msg(fd, 400, "文件格式、大小或额度不符合要求");
        return;
    }
    int ok = put(channel, counts, 2);
    for (int i = 0; ok && i < counts[0]; i++) {
        uint32_t size = htonl(files[i].size);
        ok = put(channel, files[i].name, 256) && put(channel, &size, 4);
    }
    if (!ok || !sender(channel, files, counts[0], counts[1])) {
        msg(fd, 400, "传输中断，请双方重启程序");
        exit(1);
    }
    msg(fd, 200, "密文和密钥封装已全部发出。接收端在本地完成解密。");
}

static int read_catalog(void) {
    if (!get(channel, counts, 2) || counts[0] < 2 || counts[0] > MAX_N ||
        !counts[1] || counts[1] >= counts[0]) return 0;
    size_t total = 0;
    for (int i = 0; i < counts[0]; i++) {
        File *f = &files[i];
        uint32_t size;
        if (!get(channel, f->name, sizeof f->name) || !get(channel, &size, 4)) return 0;
        char *end = memchr(f->name, 0, sizeof f->name);
        if (!end || !valid_name(f->name, end - f->name)) return 0;
        f->size = ntohl(size);
        if (f->size > LIMIT - total) return 0;
        total += f->size;
    }
    return 1;
}
static void catalog(Socket fd) {
    if (!active) {
        struct pollfd r = {channel, POLLIN, 0};
        if (poll(&r, 1, 0) <= 0) {
            msg(fd, 200, "");
            return;
        }
        if (!read_catalog()) {
            msg(fd, 400, "连接断开或文件目录无效，请双方重启程序");
            exit(1);
        }
        active = 1;
    }
    char data[10000];
    int len = snprintf(data, sizeof data, "%d", counts[1]);
    for (int i = 0; i < counts[0]; i++)
        len += snprintf(data + len, sizeof data - len, "\n%u\t%s", files[i].size, files[i].name);
    msg(fd, 200, data);
}
static void take(Socket fd, byte *p, size_t len, int native) {
    if (native) {
        if (len < 32 || !valid_folder(p)) {
            msg(fd, 400, "保存位置已变更，请重新选择文件夹。");
            return;
        }
        p += 32;
        len -= 32;
    }
    int choices[MAX_N], used[MAX_N] = {0};
    if (!active || len != counts[1]) {
        msg(fd, 400, "请先获取目录并选满额度");
        return;
    }
    for (size_t i = 0; i < len; i++) {
        if (p[i] >= counts[0] || used[p[i]]) {
            msg(fd, 400, "选择重复或越界");
            return;
        }
        choices[i] = p[i];
        used[p[i]] = 1;
    }
    size_t size = 0;
    for (size_t j = 0; j < len; j++) size += files[choices[j]].size;
    byte *plain = size <= LIMIT ? malloc(size ? size : 1) : NULL;
    if (!plain) {
        msg(fd, 500, "无法分配接收内存");
        return;
    }
    active = 0;
    int ok = receiver(channel, files, counts[0], counts[1], choices, plain);
    if (ok && native) {
        char names[MAX_N * 257], name[256];
        size_t offset = 0, pos = 0;
        for (size_t j = 0; j < len; j++) {
            File *file = &files[choices[j]];
            int written = save_selected(file->name, plain + offset, file->size, name);
            pos += snprintf(names + pos, sizeof names - pos, "%s\n", written ? name : "");
            offset += file->size;
        }
        msg(fd, 200, names);
    } else if (ok)
        reply(fd, 200, "application/octet-stream", plain, size);
    else
        msg(fd, 400, "协议或文件校验失败，请重启程序");
    OPENSSL_cleanse(plain, size);
    free(plain);
    if (!ok) exit(1);
}
void dispatch(Socket fd, int port, const char *path, byte *body, size_t len) {
    if (!strcmp(path, "/mode"))
        msg(fd, 200, lan ? "lan" : "local");
    else if (port == 8711 && !strcmp(path, "/offer"))
        offer(fd, body, len);
    else if (port == 8712 && !strcmp(path, "/catalog"))
        catalog(fd);
    else if (port == 8712 && !strcmp(path, "/take"))
        take(fd, body, len, 0);
    else if (port == 8712 && !strcmp(path, "/folder") && !len)
        choose_folder(fd);
    else if (port == 8712 && !strcmp(path, "/save"))
        take(fd, body, len, 1);
    else
        msg(fd, 404, "未找到操作");
}
static void serve(Socket server, int alice) {
    int port = alice ? 8711 : 8712;
    for (;;) {
        struct pollfd p[2] = {{server, POLLIN, 0}, {channel, 0, 0}};
        if (poll(p, 2, -1) < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (p[1].revents & (POLLHUP | POLLERR)) break;
        if (p[0].revents & POLLIN) {
            Socket fd = accept(server, NULL, NULL);
            if (fd == INVALID_SOCKET) break;
            handle(fd, port);
            closesocket(fd);
        }
    }
}
int main(int argc, char **argv) {
#ifdef _WIN32
    WSADATA w;
    if (WSAStartup(MAKEWORD(2, 2), &w)) return 1;
    SetConsoleOutputCP(CP_UTF8);
    setlocale(LC_ALL, ".UTF8");
#else
    umask(0077);
    signal(SIGPIPE, SIG_IGN);
#endif
    if (argc == 5 && !strcmp(argv[1], "decrypt")) {
        if (decrypt_file(argv[2], argv[3], argv[4])) {
            puts("校验通过，解密成功");
            return 0;
        }
        fputs("解密失败，请检查密文、密钥或目标路径（不能覆盖现有文件）\n", stderr);
        return 1;
    }
    if (argc > 1 && (!strcmp(argv[1], "lan") || !strcmp(argv[1], "send") ||
                     !strcmp(argv[1], "receive"))) {
        char addr[64];
        int menu = !strcmp(argv[1], "lan");
        if (argc != (menu ? 2 : 3)) {
            puts("用法：ot lan | ot send 本机IPv4 | ot receive 发送方IPv4");
            return 1;
        }
        int alice = menu ? lan_menu(addr) : !strcmp(argv[1], "send");
        if (alice < 0) return 1;
        lan = 1;
        int port = alice ? 8711 : 8712;
        Socket web = listener(port);
        channel = lan_open(alice, menu ? addr : argv[2]);
        if (channel == INVALID_SOCKET) return 1;
        printf("配对成功，请打开%s http://127.0.0.1:%d/  Ctrl+C 停止\n",
               alice ? "发送端" : "接收端", port);
        fflush(stdout);
        if (menu) {
#ifdef _WIN32
            system(alice ? "start http://127.0.0.1:8711/" : "start http://127.0.0.1:8712/");
#elif defined(__APPLE__)
            system(alice ? "/usr/bin/open http://127.0.0.1:8711/" : "/usr/bin/open http://127.0.0.1:8712/");
#endif
        }
        serve(web, alice);
        lan_close();
        closesocket(web);
        return 0;
    }
#ifdef _WIN32
    // Windows 没有 fork，子进程通过系统分配的回环端口连接父进程。
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    if (argc == 3 && !strcmp(argv[1], "receiver")) {
        addr.sin_port = htons(atoi(argv[2]));
        channel = socket(AF_INET, SOCK_STREAM, 0);
        if (connect(channel, (void *)&addr, sizeof addr)) return 1;
        serve(listener(8712), 0);
        return 0;
    }
    Socket a = listener(8711), bridge = listener(0);
    int len = sizeof addr;
    if (getsockname(bridge, (void *)&addr, &len)) return 1;
    char number[8];
    snprintf(number, sizeof number, "%u", ntohs(addr.sin_port));
    SetHandleInformation((HANDLE)a, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation((HANDLE)bridge, HANDLE_FLAG_INHERIT, 0);
    intptr_t child = _spawnl(_P_NOWAIT, argv[0], "ot.exe", "receiver", number, (char *)NULL);
    if (child == -1) return 1;
    struct pollfd incoming = {bridge, POLLIN, 0};
    if (poll(&incoming, 1, 10000) <= 0) return 1;
    channel = accept(bridge, NULL, NULL);
    closesocket(bridge);
    puts("发送方 http://127.0.0.1:8711/   接收方 http://127.0.0.1:8712/");
    serve(a, 1);
    CloseHandle((HANDLE)child);
    WSACleanup();
#else
    int a = listener(8711), b = listener(8712), s[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, s)) return 1;
    pid_t pid = fork();
    if (pid < 0) return 1;
    if (pid == 0) {
        close(a);
        close(s[0]);
        channel = s[1];
        serve(b, 0);
    } else {
        close(b);
        close(s[1]);
        channel = s[0];
        puts("发送方 http://127.0.0.1:8711/   接收方 http://127.0.0.1:8712/   Ctrl+C 停止");
        fflush(stdout);
        serve(a, 1);
        kill(pid, SIGTERM);
        waitpid(pid, NULL, 0);
    }
#endif
    return 0;
}
