# SM-OT

用 C 和 OpenSSL 3 实现的 **n 选 k 文件不经意传输（Oblivious Transfer）**。在一台电脑上打开两个浏览器页面，Alice 发布 n 份文件并设定额度，Bob 在本地选择 k 份。双方进程交换全部文件密文和密钥封装，Bob 只解开所选文件，选择编号留在接收端。

例如，Alice 发布四份资料并设置 `k = 1`。Bob 选第三份后，接收端只保存第三份明文。将额度改成 2，再次发布即可体验四选二。

[直接运行](#直接运行) · [从源码构建](#从源码构建) · [第一次传输](#第一次传输) · [常见问题](#常见问题) · [协议细节](PROTOCOL.md)

## 直接运行

打开仓库的 **Releases** 页面，在对应版本的 **Assets** 下下载与操作系统匹配的压缩包。选择下表中的文件。GitHub 自动生成的 Source code 压缩包需要自行编译。

| 系统 | 下载文件 | 完整解压后运行 |
| --- | --- | --- |
| Windows 10/11，Intel 或 AMD 64 位 | `OT-Windows-x64.zip` | 双击 `start.bat` |
| macOS 15 及以上，Apple 芯片 | `OT-macOS-arm64.zip` | 双击 `启动.command` |

1. 解压到可写目录。保留可执行文件、启动脚本和 `index.html` 在同一目录。运行包已静态链接 OpenSSL，无需另装编译器、Python 或 OpenSSL。
2. 启动后保留终端窗口。若页面未自动打开，访问 [发送端](http://127.0.0.1:8711/)，再点击右上角的“打开接收端”，或直接访问 [接收端](http://127.0.0.1:8712/)。
3. 按下文“第一次传输”操作。结束时在服务所在的终端按 `Ctrl+C`，关闭浏览器标签页不会停止服务。

**版本状态**　macOS arm64 已进行本地运行与回归验证。Windows x64 运行包由交叉编译生成，尚未完成 Windows 实机验证。两个包均未进行商业代码签名。

可下载同一版本的 `SHA256SUMS.txt` 校验压缩包。在下载目录运行对应命令，将摘要与同名条目比对。

```powershell
# Windows PowerShell
Get-FileHash .\OT-Windows-x64.zip -Algorithm SHA256
```

```sh
# macOS 终端
shasum -a 256 OT-macOS-arm64.zip
```

## 从源码构建

### 1. 获取源码

在仓库首页选择 **Code → HTTPS**，复制以 `.git` 结尾的地址。安装 Git 后，在终端执行以下命令。第二个参数会将本地目录固定命名为 `SM-OT`。

```sh
git clone "https://github.com/Mia806qy/SM-OT.git" SM-OT
cd SM-OT
```

也可以选择 **Code → Download ZIP**，解压并进入包含 `Makefile`、`src/` 和 `index.html` 的项目根目录。后续编译命令均在此目录执行。Git 克隆的副本日后可通过 `git pull --ff-only` 更新，更新后重新编译。

### 2A. macOS

安装 Xcode 命令行工具和 [Homebrew](https://brew.sh/)。已安装命令行工具时跳过第一行。首次安装请等待系统安装窗口完成后再继续。

```sh
xcode-select --install
brew install openssl@3
make SSL="$(brew --prefix openssl@3)"
./ot
```

终端显示两个本地地址后，打开 [发送端](http://127.0.0.1:8711/)。以后可直接运行 `./ot` 或双击 `启动.command`。如需更换 OpenSSL 位置，先执行 `make clean`，再指定新的 `SSL` 路径构建。

### 2B. Windows x64

安装 [MSYS2](https://www.msys2.org/)，在开始菜单中打开 **MSYS2 UCRT64** 终端。更新环境，若提示关闭终端，重新打开 UCRT64 并再次执行更新。

```sh
pacman -Syu
pacman -S --needed mingw-w64-ucrt-x86_64-gcc mingw-w64-ucrt-x86_64-openssl
```

进入刚才克隆的目录。例如 Windows 路径 `C:\code\SM-OT` 对应下面的 `cd` 命令，请按实际位置替换。以下命令在 UCRT64 终端执行。

```sh
cd /c/code/SM-OT
gcc -O2 -std=c11 -Wall src/*.c -static -lcrypto -lws2_32 -lcrypt32 -ladvapi32 -lbcrypt -luser32 -lole32 -luuid -o ot.exe
./ot.exe
```

成功后项目根目录会出现 `ot.exe`。打开 [发送端](http://127.0.0.1:8711/)。以后也可从资源管理器双击 `start.bat` 启动。启动一次即可同时提供发送与接收服务。

## 第一次传输

准备四个内容不同的普通文件和一个空的接收目录。两个页面必须在运行程序的同一台电脑上打开。

1. **发送端**　拖入四个文件，设置接收额度 `k = 2`，点击“加密并发送”。页面等待接收方完成选择。
2. **接收端**　点击“选择文件夹”，在系统窗口中选择接收目录。点击“获取文件列表”，确认页面显示“4 选 2”。
3. **选择与解密**　勾选两份文件，点击“解密并保存”。核对保存提示、文件名和内容。已存在的同名文件会保留，新文件名追加序号。
4. **再次传输**　发送端重新发布即可创建新授权。若想体验二选一，添加两份文件并设 `k = 1`。

也可在第 2 步选择“手动下载”。勾选后点击“获取密钥并解密”，再点击每份文件旁的下载链接。两种模式都由本地 C 进程解密。手动模式下请在刷新页面或获取新目录前完成下载。

**输入限制**　2 ≤ n ≤ 32，1 ≤ k < n，总大小不超过 32 MiB，文件名最多 240 个 UTF-8 字节。为便于跨平台使用，避免系统保留名称和特殊路径字符。

## 工作原理

| 模块 | 作用 |
| --- | --- |
| SM4-CTR | 为每份文件独立生成 16 字节密钥，批量加密内容 |
| HMAC-SM3 | 接收端先验证文件头、计数器和密文，再解密 |
| SM2 | 用每轮构造的候选公钥封装各文件密钥 |
| OT | 接收方每轮掌握一个目标公钥对应的私钥，执行 k 轮，复用已传输的文件密文 |

[协议说明](PROTOCOL.md) 给出公钥构造、密文布局和复杂度。发送与接收进程运行在同一台电脑上，文件名、大小、n 和 k 公开。本项目用于半诚实模型下的教学与研究，未提供远程身份认证或本机用户隔离。请使用非敏感文件。

## 项目结构

```text
src/
  main.c          进程管理、文件目录和保存流程
  http.c, io.h    HTTP 请求及跨平台套接字读写
  folder.c        系统目录选择与重名处理
  ot.c, ot.h      发送、接收及多轮选择
  sm2.c, sm4.c    密钥封装与分组密码
  file.c          文件加密、认证与解密
index.html        两端共用的界面
Makefile          macOS 构建、回归与性能实验
tests.c           自动化回归用例
benchmark.c       性能测量
experiments/summary.py    汇总测量记录
```

## 开发与验证

在 macOS 项目根目录运行以下命令。自动化用例使用内存数据，覆盖 SM4 已知向量、OpenSSL 对照、SM2 解封、异常输入及多轮文件恢复。

```sh
make check SSL="$(brew --prefix openssl@3)"
make bench SSL="$(brew --prefix openssl@3)"
python3 experiments/summary.py
```

后两条命令用于可选的性能实验。每次运行生成独立的 `experiments/run-*/`，包含原始记录 `raw.csv`、环境与源码快照。汇总脚本使用 Python 3 标准库，输出 `summary.csv`。Windows 运行程序无需执行这些 POSIX 测试。

## 常见问题

| 现象 | 处理方法 |
| --- | --- |
| 打开网页后无法发送 | 启动程序并访问本机 HTTP 地址，直接双击 HTML 文件无法连接服务。 |
| 提示 Address already in use | 查看是否已启动服务，在原终端按 Ctrl+C 停止后再运行。 |
| 接收端没有文件 | 发送端先点击“加密并发送”，接收端再获取列表。 |
| 目录窗口无法打开 | 在桌面环境运行程序，或改选“手动下载”。若额度已用完，请重新发布。 |
| 系统拦截未签名程序 | 核对下载来源和摘要，也可选择从源码编译。 |
| 编译时报找不到 OpenSSL | macOS 检查 `brew --prefix openssl@3`，Windows 核对终端是否为 UCRT64 且已安装对应的 OpenSSL 包。 |

## 参与贡献

欢迎通过 Issues 报告问题或提出改进建议，也欢迎提交 Pull Request。请注明系统版本、架构、复现步骤、预期与实际结果，并移除个人文件、用户名和本机路径。

## 许可证

项目代码采用 [MIT License](LICENSE)。运行包包含静态链接的 OpenSSL，其许可证随包附于 `OpenSSL-LICENSE.txt`。
