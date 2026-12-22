#pragma once
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <direct.h>
#include <io.h>
#include <process.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#define poll WSAPoll
#define strcasecmp _stricmp
#define strncasecmp _strnicmp
#define make_dir(p) _mkdir(p)
typedef SOCKET Socket;
#else
#include <arpa/inet.h>
#include <poll.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>
#define closesocket close
#define make_dir(p) mkdir(p, 0700)
#define INVALID_SOCKET (-1)
typedef int Socket;
#endif
static inline int raw_transfer(Socket fd, void *buf, size_t n, int sending) {
    char *p = buf;
    while (n) {
        int r = sending ? send(fd, p, (int)n, 0) : recv(fd, p, (int)n, 0);
#ifndef _WIN32
        if (r < 0 && errno == EINTR) continue;
#endif
        if (r <= 0) return 0;
#ifdef OT_BENCH
        extern void bench_io(int sending, int bytes);
        bench_io(sending, r);
#endif
        n -= r;
        p += r;
    }
    return 1;
}
#if defined(OT_BENCH) || defined(OT_TEST)
#define transfer raw_transfer
#else
int transfer(Socket fd, void *buf, size_t n, int sending);
Socket lan_open(int alice, const char *ip);
int lan_menu(char ip[64]);
void lan_close(void);
#endif
#define put(fd, p, n) transfer(fd, p, n, 1)
#define get(fd, p, n) transfer(fd, p, n, 0)
