# 可复现部署

以下流程逆向自真实生产环境（iPhone 15 Pro / iOS 27 / Ubuntu 24.04 1核1GB VPS）。命令均基于真实实现；标注「示例」处需替换为你自己的值。

## 1. VPS 与依赖

- Ubuntu 24.04，1 核 1GB 为最低实测配置（release 构建约 9 分钟）。
- Rust（stable，cargo）、FFmpeg（HEVC 离线解码用）、Tailscale。

```bash
sudo apt update && sudo apt install -y ffmpeg build-essential pkg-config
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
curl -fsSL https://tailscale.com/install.sh | sh && sudo tailscale up
```

## 2. 首次配对（只需一次）

1. iPhone 插线连接一台电脑（Windows/macOS），完成信任与配对，生成 Remote Pairing 配对文件 `rp-pairing.plist`。
2. 将配对文件迁移到 VPS：`/var/lib/iphone-control/rp-pairing.plist`，权限 `0600`。

```bash
sudo install -d -m700 /var/lib/iphone-control
sudo install -m600 rp-pairing.plist /var/lib/iphone-control/rp-pairing.plist
```

配对文件含设备信任材料，**绝不提交到 Git**（.gitignore 已覆盖 `*pairing*.plist`）。

## 3. LTPK Pair-Verify

daemon 连接手机时执行严格 Pair-Verify：LTPK 只在 Pair-Setup M6 出现；无固定身份时拒绝学习信任（非 TOFU）；半固定提前拒绝；已固定严格验签，仅明确 `PairVerifyFailed` 允许轮换。设置 `ICTL_EXPECTED_UDID` 可做 UDID 交叉校验（未设置时只日志不拒绝，非 fail-closed）。

## 4. Tailscale 网络

- 手机与 VPS 加入同一 tailnet；手机安装 Tailscale 并保持连接。
- 控制通道：VPS 直连手机 tailnet 地址（100.x.x.x）49152 端口（`ICTL_DIRECT_IP` / `ICTL_RP_PORT`，默认 49152）。
- ACL 脱敏示例见 `examples/tailscale-acl.example.json`。注意：示例中 ssh 为 accept 是少一层防护的取舍，按需改回 check。
- 手机必须连 Wi-Fi；纯 5G 不能新建控制连接。

## 5. 编译安装

```bash
git clone https://github.com/Peanut11080/muse-iphone-control-cloud.git
cd muse-iphone-control-cloud
./install.sh
# 等价于: cargo build --release && sudo install -m755 target/release/iphone-control /usr/bin/iphone-control
```

## 6. systemd 服务

示例 unit 见 `deploy/iphone-control.service`，HEVC 开关 drop-in 见 `deploy/hevc.conf.example`：

```bash
mkdir -p ~/.config/systemd/user/iphone-control.service.d
cp deploy/hevc.conf.example ~/.config/systemd/user/iphone-control.service.d/hevc.conf
systemctl --user daemon-reload
systemctl --user enable --now iphone-control
sudo loginctl enable-linger "$USER"   # 开机自启、无需登录
```

环境变量示例见 `examples/env.example`（脱敏，替换 100.x.x.x 与 UDID）。

## 7. HEVC 截图与 PNG 回退

`ICTL_LATEST_FRAME=1` 启用 HEVC 关键帧截图（默认关）：截图时请求新关键帧、等待帧更新、本地离线解码（半尺寸）。解码失败自动回退 PNG。生产实测 2.5–3 秒、图约 58 KB；PNG 原路径十几秒。异常时删除 drop-in 并重启即回退：

```bash
rm ~/.config/systemd/user/iphone-control.service.d/hevc.conf
systemctl --user restart iphone-control
```

## 8. Muse 接入（真实链路）

没有独立 MCP endpoint。Muse 经 Tailscale 代理 SSH 到 VPS，运行：

```bash
/usr/bin/iphone-control mcp --local   # stdio MCP，daemon 走本地 socket
```

因此 MCP 层无独立认证，安全等于 SSH + tailnet。在 Muse 中将该 SSH 命令配置为 MCP/Connector 工具来源；敏感操作确认是对话约定，非代码强制。

## 9. 验收流程

依次验证：status 可达 → screenshot 返回当前画面（HEVC 约 2.5–3 秒）→ list_elements 返回元素（实测 10.75 秒）→ tap 点击生效（实测 5.35 秒）→ swipe 滑动 → 打开 App 并截图确认。全部在手机连 Wi-Fi 时进行。

## 10. 更新 / 回滚 / 卸载

```bash
# 更新前备份
sudo cp /usr/bin/iphone-control /usr/bin/iphone-control.bak
git pull && ./install.sh && systemctl --user restart iphone-control
# 回滚
sudo install -m755 /usr/bin/iphone-control.bak /usr/bin/iphone-control
systemctl --user restart iphone-control
# 卸载
systemctl --user disable --now iphone-control
sudo rm /usr/bin/iphone-control
```
