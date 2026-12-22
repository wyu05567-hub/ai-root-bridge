# AI Root Bridge

给 AI Agent（DeepSeek Harness / Claude Code / 任意能写文件的 Agent）用的 Android root 命令桥。
KernelSU / Magisk 模块，Rust 写的单二进制守护进程。

## 特性

- 令牌随机生成，只存 `/data/adb/rootbridge/token`（root 600），不写死、不进仓库
- 每个请求独立线程 + 硬超时（默认 5s，超时 kill 整个进程组）
- **危险命令闸门**：`dd if=/dev/block`、`mkfs`、`rm -rf /data`、`setenforce 0`、`rm -f token` 等直接 403 拒绝；
  `pm uninstall`、`reboot`、`settings put`、`rm -rf` 等灰区命令放行但告警（输出带 `[guard:warn]`）
- 限速 60 req/min、并发上限 4、结果文件 1h 自动清理
- **自说明**：桥启动时写 `/sdcard/Download/.rb/README.md`；请求 `info` 返回协议自述；
  成功回执末尾附 `# ai-root-bridge ok (protocol: .rb/README.md)`
- 单二进制 ~350KB，arm64，无依赖

## 协议

请求写到 `/sdcard/Download/.rb/in/<id>.sh`：

```
#rb <token>
<shell 命令>
```

结果在 `/sdcard/Download/.rb/out/`：

| 文件 | 内容 |
|---|---|
| `<id>.out` | 命令输出（stdout+stderr） |
| `<id>.code` | 退出码（0 成功，124 超时，403 被闸门拦截，429 限速/并发满，126 令牌错误） |
| `<id>.meta` | `timed_out= size= guard=` |
| `<id>.done` | 完成标记 |

token 在 `/data/adb/rootbridge/token`（root 可读）。发空命令 / `info` / `#help` 会返回协议自述。

## 安装

1. KernelSU → 模块 → 安装本仓库 Release 的 zip
2. 真重启（或模块页 Action 按钮启动）
3. `cat /data/adb/rootbridge/token` 拿到 token

## 目录

| 路径 | 作用 |
|---|---|
| `/data/adb/rootbridge/` | token、pid、maxrun（超时秒数，默认 5） |
| `/sdcard/Download/.rb/in` | 请求 |
| `/sdcard/Download/.rb/out` | 结果 |
| `/sdcard/Download/.rb/bridge.log` | 运行日志 |
| `/sdcard/Download/.rb/README.md` | 桥自写的协议说明 |

## 构建

```sh
cd module && cargo build --release   # 需要 Rust 1.75+，target aarch64
```
