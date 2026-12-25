# muse-iphone-control-cloud

**让 Muse AI 通过云服务器远程控制 iPhone。电脑关机也能用。**

[English](#english) | [中文](#中文)

---

## 中文

### 这是什么？

这是一个基于开源项目 `iphone-control` 改造的云端 iPhone 控制方案，目标是让 Muse AI 能够通过 MCP 控制真实的 iPhone。

传统的 iPhone 自动化方案通常需要一台 Mac 或 Windows 电脑持续运行控制服务。这个项目尝试把控制服务迁移到云服务器，结合 Tailscale 建立设备间的通信通道。

**核心思路：云服务器常驻 + Tailscale 网络连接 + iPhone 本地控制。**

手机连接 Wi-Fi 后，即使家里的电脑已经关机，Muse 仍然可以通过云端服务向 iPhone 发送控制指令。

### 主要特性

- **云端常驻**：控制服务部署在 VPS，不需要个人电脑持续开机。
- **Muse AI 接入**：通过 MCP 提供 iPhone 控制能力。
- **Tailscale 网络**：利用私有网络连接云服务器和 iPhone。
- **严格认证**：采用 LTPK Pair-Verify 认证机制。
- **HEVC 截图加速**：通过关键帧解码优化截图速度。
- **自动降级**：HEVC 解码失败时自动回退 PNG 截图。
- **低成本部署**：普通低配 VPS 即可尝试运行。

### 截图性能

这是本项目目前比较有实际意义的一项优化。

| 指标 | 原方案 | 优化后 |
|---|---:|---:|
| 截图耗时 | 十几秒 | 约 2–3 秒 |
| 截图方式 | PNG | HEVC 关键帧 |
| 解码失败处理 | — | 自动回退 PNG |

优化后的 HEVC 截图经过隔离测试和生产环境验证。

### 与 Pinky / WDA 方案的区别

| 对比项目 | Pinky / 传统 WDA 部署 | 本项目 |
|---|---|---|
| 控制服务 | 通常依赖本地电脑 | 云服务器常驻 |
| 电脑持续开机 | 通常需要 | 不需要 |
| 额外硬件 | 视部署方式而定 | 不需要 |
| 开发者签名续期 | 传统 WDA 部署可能需要 | 目标方案无需周期性重签 |
| 远程访问 | 取决于部署方式 | Tailscale |
| Muse 接入 | 需要额外配置 | 面向 Muse MCP 接入 |

这里比较的是部署架构和维护方式，不代表所有 Pinky 或 WDA 实现都具有相同限制。

### 工作原理

```text
             Muse AI
                |
                | MCP
                v
       Cloud VPS Server
                |
                | Tailscale
                v
          iPhone Device
                |
        +-------+-------+
        |               |
     Control          Screen
        |               |
   Touch / Swipe    HEVC / PNG
        |               |
        +-------+-------+
                |
          Result to Muse
```

云服务器负责常驻控制服务，Tailscale 负责网络连接，iPhone 负责实际执行操作。

### 部署环境

建议准备：

- 一台 Linux VPS。
- 一部支持的 iPhone。
- iPhone 与云服务器之间可用的 Tailscale 网络。
- Muse 支持自定义 MCP 服务接入。
- 完成必要的设备配对和认证。

本项目不要求额外购买 Mac，也不要求个人电脑长期运行。

### 部署步骤

以下是部署流程概览，具体命令以仓库实际提供的安装脚本和配置文件为准。

**Step 1：准备 VPS**

安装 Linux 环境及必要依赖，确保服务器能够持续运行控制服务。

**Step 2：安装 Tailscale**

在 VPS 和 iPhone 上配置 Tailscale，完成设备授权和网络连接。

**Step 3：部署 iphone-control**

基于上游 iphone-control 部署云端控制服务，并配置必要的设备配对信息。

**Step 4：配置认证**

完成 LTPK Pair-Verify 认证，确保设备控制请求经过合法身份验证。

**Step 5：启用截图优化**

配置 HEVC 关键帧截图功能，并保留 PNG 降级路径。

**Step 6：配置 Muse MCP**

将云端 MCP 服务地址配置到 Muse，完成工具发现和调用测试。

**Step 7：测试设备控制**

依次验证：
- 屏幕截图
- 元素识别
- 点击
- 滑动
- 文本输入
- App 操作

> 注意：以上为部署流程，不是已经验证的通用一键安装命令。实际安装参数、服务名称和配置字段应以仓库中的对应文件为准。

### 安全边界

设备控制涉及个人手机，因此安全配置不能省略。

1. 不要将 iPhone 配对文件提交到 GitHub。
2. 不要提交任何私钥、认证密钥或敏感凭据。
3. 不要公开 VPS 真实 IP 和内部网络地址。
4. 不要将控制接口直接暴露到公网。
5. 优先通过 Tailscale 私有网络访问控制服务。
6. 对支付、删除、发送消息等敏感操作保留人工确认。
7. 不要将设备认证材料上传到公共仓库。

建议使用 `.gitignore` 排除所有配对材料、密钥、环境变量文件和运行日志。

### 成本

本项目不需要购买额外的 Mac 或专用硬件。

采用低配 VPS 即可尝试部署。

| 项目 | 参考成本 |
|---|---:|
| 低配 VPS | 一年一百多元人民币左右 |
| Tailscale | 可使用免费方案，具体取决于使用条件 |
| 额外硬件 | 不需要 |

实际价格取决于 VPS 服务商、地区和配置。

### 已知局限

目前仍有一些明确的使用限制：

- **必须连接 Wi-Fi**：当前方案依赖 Wi-Fi 网络环境。
- **5G 暂不可用**：手机切换到蜂窝移动网络时，当前控制链路不能正常工作。
- **Accessibility 操作仍有延迟**：元素识别和部分交互耗时仍有优化空间。
- **网络稳定性影响体验**：Tailscale 隧道重连可能增加请求耗时。
- **设备认证必须正确配置**：不能跳过必要的配对和身份验证。

这些是当前版本的实际限制，不应把项目理解为任何网络环境下都能随时控制手机。

### 项目状态

当前已完成：

- [x] 云端控制服务部署
- [x] Tailscale 网络连接
- [x] LTPK Pair-Verify 认证
- [x] HEVC 关键帧截图优化
- [x] PNG 自动降级
- [x] 生产环境部署
- [x] 基础设备交互验证
- [ ] Accessibility 性能进一步优化
- [ ] 诊断日志降级与整理
- [ ] 蜂窝网络控制支持

---

## English

### What is this?

`muse-iphone-control-cloud` is a cloud-based iPhone control solution adapted from the open-source `iphone-control` project.

Its goal is to let Muse AI interact with a real iPhone through MCP, without requiring a personal computer to remain powered on.

The architecture combines:

- An always-on Linux VPS
- Tailscale private networking
- iPhone device control
- LTPK Pair-Verify authentication
- HEVC keyframe-based screenshots

### Key Features

- **Cloud-hosted**: Run the control service on a VPS instead of a continuously running personal computer.
- **Muse integration**: Expose iPhone control capabilities through MCP.
- **Private networking**: Use Tailscale to connect the VPS and iPhone.
- **Device authentication**: Use LTPK Pair-Verify.
- **Faster screenshots**: HEVC keyframe decoding reduces screenshot latency.
- **Automatic fallback**: Fall back to PNG when HEVC decoding fails.
- **Low operating cost**: A low-spec VPS is sufficient for the current deployment.

### Screenshot Performance

| Metric | Original | Optimized |
|---|---:|---:|
| Screenshot latency | Over 10 seconds | Around 2–3 seconds |
| Method | PNG | HEVC keyframes |
| Failure handling | — | Automatic PNG fallback |

The HEVC optimization has been tested in isolation and deployed to production.

### Architecture

```text
             Muse AI
                |
                | MCP
                v
       Cloud VPS Server
                |
                | Tailscale
                v
          iPhone Device
                |
        +-------+-------+
        |               |
     Control          Screen
        |               |
   Touch / Swipe    HEVC / PNG
        |               |
        +-------+-------+
                |
          Result to Muse
```

### Deployment Overview

1. Prepare a Linux VPS.
2. Install and configure Tailscale on the VPS and iPhone.
3. Deploy the adapted `iphone-control` service.
4. Configure device pairing and LTPK Pair-Verify authentication.
5. Enable HEVC screenshot optimization.
6. Configure the MCP endpoint in Muse.
7. Test screenshots and device interactions.

Exact installation commands and configuration parameters should follow the actual repository implementation.

### Security

Never commit:

- iPhone pairing files
- Private keys
- Authentication credentials
- VPS public IP addresses
- Internal network configuration
- Sensitive diagnostic logs

Keep the control endpoint private and restrict access through Tailscale. Sensitive operations should require user approval.

### Cost

A low-cost VPS is sufficient for the current deployment.

Estimated VPS cost: approximately RMB 100+ per year, depending on the provider and configuration.

No additional Mac or dedicated hardware is required.

### Known Limitations

- Wi-Fi connectivity is currently required.
- Cellular 5G access is not currently supported.
- Accessibility operations still have noticeable latency.
- Tailscale reconnections may increase request latency.

This project is functional, but it is not intended to claim universal or unrestricted iPhone remote access.

### Project Status

- [x] Cloud-hosted control service
- [x] Tailscale networking
- [x] LTPK Pair-Verify authentication
- [x] HEVC screenshot optimization
- [x] Automatic PNG fallback
- [x] Production deployment
- [x] Basic interaction tests
- [ ] Further Accessibility performance improvements
- [ ] Diagnostic log cleanup
- [ ] Cellular network support

---

**Built for people who want Muse AI to control a real iPhone, without keeping a computer running 24/7.**

Made with care, tested in real environments, and still improving.

## 安装与配置示例（脱敏）

```bash
git clone https://github.com/Peanut11080/muse-iphone-control-cloud.git
cd muse-iphone-control-cloud
cargo build --release
sudo install -m755 target/release/iphone-control /usr/bin/iphone-control
```

```ini
# ~/.config/systemd/user/iphone-control.service.d/hevc.conf
[Service]
Environment=ICTL_LATEST_FRAME=1
Environment=ICTL_DIRECT_IP=100.x.x.x
Environment=ICTL_EXPECTED_UDID=<your-udid>
```

配对文件放 `/var/lib/iphone-control/rp-pairing.plist`（0600），不要提交到仓库。手机和服务器都加入同一 Tailscale 网络，手机连 Wi-Fi。
