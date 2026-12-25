# muse-iphone-control-cloud

**让 Muse AI 通过云服务器远程控制 iPhone，电脑关机也能用。**

[English](README.en.md) | [部署文档](docs/DEPLOYMENT.md) | [上游归属](docs/UPSTREAM.md)

基于开源项目 [iphone-control](https://github.com/Derrors/iphone-control)（0.5.3）改造：控制服务常驻云 VPS，经 Tailscale 私有网络连接 iPhone，Muse 通过 MCP 调用。不需要个人电脑持续开机，不需要额外硬件，不需要开发者签名续期。

## 核心差异

| | 本项目 | 传统本地/WDA 方案 |
|---|---|---|
| 控制服务 | 云 VPS 常驻 | 本地电脑常开 |
| 网络 | Tailscale 私有网络 | 局域网/USB |
| 认证 | LTPK Pair-Verify 严格认证 | 视实现而定 |
| 截图 | HEVC 关键帧，约 2.5–3 秒 | PNG，十几秒 |

## 首次配对 vs 日常运行

- **首次配对**：iPhone 需插线连接一台电脑完成配对，生成配对文件后迁移到 VPS（见部署文档）。只需一次。
- **日常运行**：手机连接 Wi-Fi 即可，电脑关机不影响。**蜂窝网络（5G）当前不可用**：纯 5G 不能新建控制连接，Wi-Fi 建连后切 5G 隧道会断。

## 真实测试环境（已验证范围）

- iPhone 15 Pro（iOS 27.3）
- Ubuntu 24.04 VPS，1 核 1GB（洛杉矶）
- 手机与 VPS 同一 Tailscale 网络，手机连 Wi-Fi

以上是实测环境，并非最低版本要求。其他 iPhone 机型和 iOS 版本尚未验证。

## 性能（真实测量，非保证值）

| 指标 | 数值 | 说明 |
|---|---|---|
| HEVC 截图 | 约 2.5–3 秒，图约 58 KB | 生产环境稳定连接下多次测量；隔离测试 2.09–3.16 秒（压等待后） |
| 原 PNG 截图 | 十几秒 | 整屏 PNG 4.24–7.18 MB |
| list_elements | 10.75 秒 | 生产单次实测，仍慢 |
| tap | 5.35 秒 | 生产单次实测，含隧道往返 |
| FFmpeg 僵尸进程 | 0 | 离线解码方案，无常驻 ffmpeg |

隧道重连时延迟会显著增加。样本量有限，不构成普遍性能保证。HEVC 解码失败时自动回退 PNG。

## 安全模型（如实说明）

三层各自独立，不要混淆：

1. **设备层**：LTPK Pair-Verify 严格认证（拒绝 TOFU 学习信任、半固定提前拒绝、仅明确 PairVerifyFailed 允许轮换）。`ICTL_EXPECTED_UDID` 未设置时只记录日志不拒绝，非 fail-closed。
2. **网络层**：Tailscale ACL 控制谁能访问 VPS 与手机。示例见 `examples/`。
3. **MCP 接口层**：**没有独立的 MCP endpoint 认证**。实际链路是 Muse 经 SSH 到 VPS，在服务器上运行 `iphone-control mcp --local`（stdio），daemon 走本地 socket。MCP 层安全等于 SSH + tailnet 安全。

敏感操作（发送/付款/删除）的人工确认是 Muse 侧对话约定，**不是 daemon 代码强制**。当前 daemon 以 root 运行，低权限隔离未完成。不要把控制接口暴露到公网；不要提交配对文件、密钥、真实 IP、UDID。

## 成本

低配 VPS 即可（实测 1 核 1GB），参考成本一年一百多元人民币；Tailscale 免费方案可用；无额外硬件。实际价格取决于服务商与地区。

## 快速开始

完整步骤见 [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md)。简要：

```bash
git clone https://github.com/Peanut11080/muse-iphone-control-cloud.git
cd muse-iphone-control-cloud
./install.sh   # 检查依赖后源码构建并安装到 /usr/bin/iphone-control
```

## 已知局限

- 必须 Wi-Fi，蜂窝网络不可用。
- list_elements 等无障碍操作仍慢。
- 首跳端口固定 49152，动态端口轮换未解决。
- root 运行；锁屏时长未测，不绕过锁屏/Face ID。

## 归属

上游 iphone-control（MIT），基准 commit `300074b`，本项目修改清单见 [docs/UPSTREAM.md](docs/UPSTREAM.md)。vendor/ 内组件保留各自许可证。
