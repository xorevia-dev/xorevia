<p align="center">
  <img src="https://resources.xorevia.net/ico/xorevia.png" alt="Xorevia" width="96" />
</p>

[English](README.md) | 简体中文

# HTTP/3 互操作回归（test-only）

用外部客户端 [aioquic](https://github.com/aiortc/aioquic) 对真实服务端跑 HTTP/3，
覆盖最容易"自己测自己全过、对外就不兼容"的路径：

| 用例 | 检查点 |
| --- | --- |
| POST 报体 | 256KB 报体走服务端流式转发，逐字节原样回显 |
| 并发流 | 同一 QUIC 连接上 8 条双向流同时进行，各自回显正确 |
| 响应 trailers | 报体之后的 HEADERS 里带 `grpc-status` / `grpc-message` |
| 响应流式报体 | 2MB / 16KB 分片，逐字节一致、分片数 > 1、1-RTT 接收密钥已变化 |
| Key Update | 客户端发起换钥后，服务端仍能正确解密新流 |
| 证书热更新 | 改写证书文件后新连接指纹变化且握手成功（UDP 监听不重建） |

服务端 `src/main.rs` 直接使用 `xorevia-rt` 的 h3 适配层，与生产路径同源；
它同时监听 TCP（h1/h2）和同端口 UDP（h3）。

## 运行前提

- Rust 工具链（仓库根目录可 `cargo build`）。
- Python **3.10+**（推荐 3.12）。
- 能安装 `aioquic` / `cryptography`（脚本会在 `src/test/interop/.venv` 里隔离安装，不污染全局）。
- 本机允许 UDP 回环（QUIC 走 UDP；防火墙需放行所选端口）。
- 端口未被占用（默认 `8443`，可用 `--port` 改）。开发机上 `8443` 常被本地代理
  （Clash/mihomo 之类）占用，回归一般用 `--port 9443`。

只有 TCP 通、UDP 不通时会卡在握手阶段（表现为等待响应超时），先确认端口没有被
别的进程以 UDP 占用：`Get-NetUDPEndpoint -LocalPort 9443`。

## 一键运行（Windows）

```powershell
cd test\interop
.\run.ps1
```

脚本会：创建 `.venv` → 安装依赖 → `cargo build --release` → 生成自签证书（缺失时）
→ 启动服务端 → 跑六个用例 → 结束服务端。

跳过重复构建：

```powershell
.\run.ps1 --skip-build
```

## 手动运行

```powershell
cd test\interop
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
cargo build --release
.\.venv\Scripts\python.exe interop.py --port 8443
```

`interop.py` 的常用参数：

```
--port 8443        监听/连接端口
--server <path>    interop-server 可执行文件（默认 target/release/interop-server[.exe]）
--cert/--key       证书路径（默认同目录 cert.pem/key.pem）
--skip-cert        复用已有证书，不重新生成
```

退出码非 0 表示有用例失败；失败信息会打印到终端，服务端日志随进程输出。
用例超时时还会额外打印**卡住的流**（`status` / 已收 `body` 长度 / trailers）与服务端
日志末尾 20 行——先看这个再判断是客户端、服务端还是端口问题。

建议连续跑 10 轮以上确认稳定（并发/换钥用例对时序敏感）：

```powershell
1..10 | ForEach-Object { .\.venv\Scripts\python.exe interop.py --port 9443 }
```

## 与产物隔离

- `Cargo.toml` 内含独立 `[workspace]`，不参与仓库主 workspace 的构建与测试；
- 构建产物（`target/`）、虚拟环境、证书都在本目录 `.gitignore` 内；
- 对 aioquic 只有测试期依赖，不会进入任何发布 crate。

## 补充：curl 对照

本机 curl 若支持 HTTP/3（`curl --version` 出现 `HTTP3`），可额外做一次独立对照：

```powershell
curl.exe --http3-only -k -X POST --data-binary "@payload.bin" https://127.0.0.1:8443/echo
```

当前开发机上的 curl 8.21 未编译 HTTP/3，因此回归以 aioquic 为准。
