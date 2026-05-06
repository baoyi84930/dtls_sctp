# OpenSSL DTLS/SCTP Performance Demo

这个小工程提供两个二进制：

- `dtls_sctp_server`：服务端，统一监听 DTLS/SCTP 连接
- `dtls_sctp_client`：客户端，支持连续建链和吞吐测试

还提供一个 Python 脚本 `scripts/perf_demo.py`，负责：

1. 安装系统依赖，包括 SCTP 开发头文件
2. 下载指定分支或 tag 的 OpenSSL 源码
3. 使用 `enable-sctp` 构建并安装 OpenSSL
4. 构建 demo
5. 启动服务端并执行性能测试

原先的 1-4 合并后，脚本现在默认是全流程执行。

## 系统依赖

脚本默认会在 `prepare` 和 `all` 阶段自动安装依赖。

当前自动安装逻辑支持 Debian/Ubuntu 的 `apt-get`，会安装：

- `build-essential`
- `ca-certificates`
- `cmake`
- `git`
- `libsctp-dev`
- `lksctp-tools`
- `perl`
- `pkg-config`
- `python3`

如果当前用户不是 `root`，脚本会通过 `sudo` 执行安装。

只安装依赖可以单独执行：

```bash
python3 scripts/perf_demo.py install-deps
```

如果你已经自己准备好了环境，也可以跳过这一步：

```bash
python3 scripts/perf_demo.py prepare --skip-system-deps
```

## 自动化能力

脚本完整覆盖以下流程：

1. 下载指定分支或 tag 的 OpenSSL 源码
2. 使用 `enable-sctp` 构建并安装 OpenSSL
3. 构建 demo
4. 启动服务端并执行性能测试

## 目录结构

```text
.
├── CMakeLists.txt
├── src/
│   ├── client.c
│   ├── common.c
│   ├── common.h
│   └── server.c
└── scripts/
    └── perf_demo.py
```

## 依赖

- Linux
- 可以工作的 SCTP 内核/系统环境

说明：

- 代码直接使用 Linux 的 `/usr/include/linux/sctp.h`
- OpenSSL 需要自行构建并开启 `enable-sctp`
- 如果机器没有 SCTP 运行环境，程序可能在 `socket/connect/listen` 阶段失败

## 一键准备

```bash
python3 scripts/perf_demo.py prepare \
  --ref openssl-3.0.13
```

默认路径：

- OpenSSL 源码：`deps/openssl`
- OpenSSL 安装目录：`install/openssl`
- demo 构建目录：`build/demo`

注意：

- 这个 demo 依赖 `BIO_new_dgram_sctp()`
- 如果你拿系统自带的 OpenSSL 直接编译，CMake 会在配置阶段直接失败
- 正确方式是先用脚本把 OpenSSL 以 `enable-sctp` 形式构建到 `install/openssl`，再编 demo

## 连续建链测试

```bash
python3 scripts/perf_demo.py run-handshake \
  --connections 1000 \
  --port 4444
```

输出示例：

```text
RESULT mode=handshake connections=1000 total_ns=... min_ns=... avg_ns=... p50_ns=... p95_ns=... max_ns=... cps=...
```

## 吞吐测试

```bash
python3 scripts/perf_demo.py run-throughput \
  --packet-size 1200 \
  --duration 10 \
  --port 4444
```

输出示例：

```text
RESULT mode=throughput packet_size=1200 duration_s=10 client_messages=... client_bytes=... client_elapsed_ns=... client_mpps=... client_mbps=... server_messages=... server_bytes=... server_elapsed_ns=... server_mpps=... server_mbps=...
```

## 全流程执行

```bash
python3 scripts/perf_demo.py all \
  --ref openssl-3.0.13 \
  --connections 1000 \
  --packet-size 1200 \
  --duration 10
```

## 手动运行二进制

先启动服务端：

```bash
./build/demo/dtls_sctp_server \
  --host 0.0.0.0 \
  --port 4444 \
  --cert install/certs/server-cert.pem \
  --key install/certs/server-key.pem \
  --verbose
```

连续建链：

```bash
./build/demo/dtls_sctp_client handshake \
  --host 127.0.0.1 \
  --port 4444 \
  --ca install/certs/server-cert.pem
```

吞吐：

```bash
./build/demo/dtls_sctp_client throughput \
  --host 127.0.0.1 \
  --port 4444 \
  --packet-size 1200 \
  --duration 10 \
  --ca install/certs/server-cert.pem
```
