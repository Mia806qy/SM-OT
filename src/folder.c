// 只允许本机系统对话框提供路径。网页只拿到临时标识和目录名。
#define _POSIX_C_SOURCE 200809L
#define COBJMACROS
#include "ot.h"
#include <openssl/rand.h>
#include <stdio.h>
#include <string.h>
#ifdef _WIN32
#include <shobjidl.h>
#endif

static char folder[4096], ticket[33];

static int pick(char *path, int cap) {
#ifdef _WIN32
    if (FAILED(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED))) return -1;
    IFileOpenDialog *dlg = NULL;
    IShellItem *item = NULL;
    PWSTR wide = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_FileOpenDialog, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_IFileOpenDialog, (void **)&dlg);
    if (SUCCEEDED(hr)) {
        IFileOpenDialog_SetTitle(dlg, L"选择解密文件的保存位置");
        hr = IFileOpenDialog_SetOptions(dlg, FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM |
                                             FOS_PATHMUSTEXIST | FOS_DONTADDTORECENT);
    }
    if (SUCCEEDED(hr)) hr = IFileOpenDialog_Show(dlg, NULL);
    if (SUCCEEDED(hr)) hr = IFileOpenDialog_GetResult(dlg, &item);
    if (SUCCEEDED(hr)) hr = IShellItem_GetDisplayName(item, SIGDN_FILESYSPATH, &wide);
    int ok = SUCCEEDED(hr) && WideCharToMultiByte(CP_UTF8,0,wide,-1,path,cap,NULL,NULL);
    CoTaskMemFree(wide);
    if (item) IShellItem_Release(item);
    if (dlg) IFileOpenDialog_Release(dlg);
    CoUninitialize();
    return ok ? 1 : (hr == HRESULT_FROM_WIN32(ERROR_CANCELLED) ? 0 : -1);
#elif defined(__APPLE__)
    // 用独立的系统进程显示面板，避免在 fork 后的接收进程中初始化 AppKit。
    FILE *pipe = popen("/usr/bin/osascript -e 'activate' -e 'try' "
                       "-e 'return POSIX path of (choose folder with prompt \"选择解密文件的保存位置\")' "
                       "-e 'on error number -128' -e 'return \"\"' -e 'end try'", "r");
    if (!pipe) return -1;
    int read_ok = fgets(path, cap, pipe) != NULL;
    if (pclose(pipe) || !read_ok || !strchr(path, '\n')) return -1;
    path[strcspn(path, "\n")] = 0;
    return *path ? 1 : 0;
#else
    (void)path; (void)cap;
    return -1;
#endif
}

void choose_folder(Socket fd) {
    char path[sizeof folder], response[sizeof folder + 34];
    int state = pick(path, sizeof path);
    if (state <= 0) {
        msg(fd, state ? 500 : 200, state ? "无法打开系统窗口，请重试或手动下载。" : "");
        return;
    }
    size_t len = strlen(path);
    while (len > 1 && strchr("/\\", path[len-1])) path[--len] = 0;
    byte random[16];
    if (RAND_bytes(random, sizeof random) != 1) {
        msg(fd, 500, "无法设置保存位置");
        return;
    }
    strcpy(folder, path);
    for (int i = 0; i < 16; i++) snprintf(ticket + 2*i, 3, "%02x", random[i]);
    const char *name = strrchr(folder, '/');
#ifdef _WIN32
    name = strrchr(folder, '\\');
#endif
    snprintf(response, sizeof response, "%s\n%s", ticket, name && name[1] ? name+1 : folder);
    msg(fd, 200, response);
}

int valid_folder(const byte *id) {
    return ticket[0] && CRYPTO_memcmp(ticket, id, 32) == 0;
}

// 使用独占创建避免覆盖同名文件。只接受单个文件名。
int save_selected(const char *name, const byte *data, size_t size, char out[256]) {
    if (!ticket[0] || !*name || strpbrk(name, "/\\:*?\"<>|\r\n") ||
        !strcmp(name, ".") || !strcmp(name, "..")) return 0;
    const char *ext = strrchr(name, '.');
    if (!ext || ext == name) ext = name + strlen(name);
    for (int i = 0; i < 1000; i++) {
        if (i) snprintf(out, 256, "%.*s (%d)%s", (int)(ext-name), name, i, ext);
        else snprintf(out, 256, "%s", name);
        char path[sizeof folder + 257];
        snprintf(path, sizeof path, "%s/%s", folder, out);
        errno = 0;
        if (save(path, data, size)) return 1;
        if (errno != EEXIST) return 0;
    }
    return 0;
}
