# 可复现部署

以下流程逆向自真实生产环境（iPhone 15 Pro / iOS 27.3 / Ubuntu 24.04 1核1GB VPS）。iOS 27.3 是当前实测版本，并非最低版本要求。命令均基于真实实现；标注「示例」处需替换为你自己的值。

## 1. VPS 与依赖

- Ubuntu 24.04，1 核 1GB 为最低实测配置（release 构建约 9 分钟）。
- Rust（stable，cargo）、FFmpeg（HEVC 离线解码用）、Tailscale。

```bash
sudo apt update && sudo apt install -y ffmpeg build-essential pkg-config
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
curl -fsSL https://tailscale.com/install.sh | sh && sudo tailscale up
```

## 2. 首次配对（只需一次）

配对文件路径由 `ICTL_RP_PAIRING_FILE` 指定，默认 `/var/lib/iphone-control/rp-pairing.plist`（代码 `crates/ictl-device/src/rp.rs`）。两条真实路径：

**路径 A：daemon 首次接触自动 Pair-Setup（代码实现）**
无配对文件时 daemon 首次连接手机会运行 Pair-Setup，手机弹出同意请求（`awaitingUserConsent`，PIN `000000`），用户在手机上同意后 daemon 生成并以 0600 写入配对文件，固定对端身份；之后只走 Pair-Verify，失败不回退重新配对。前提：手机与 VPS 已在同一 tailnet、手机连 Wi-Fi、`ICTL_DIRECT_IP` 已设置（见第 6 节），Pair-Setup 等待同意超时 180 秒。

**路径 B：Windows 插线配对后迁移（本项目生产实际流程）**
1. iPhone 插线连接 Windows 电脑，完成信任配对，用配对工具生成 Remote Pairing 文件（生产环境用的是自备 `iph.exe` 生成的 `.rppair`；**该工具不在本仓库内**，命令无法在此给出，不编造）。
2. 将文件迁移到 VPS 并改名就位：

```bash
sudo install -d -m700 /var/lib/iphone-control
sudo install -m600 rp-pairing.plist /var/lib/iphone-control/rp-pairing.plist
```

注意：迁移文件带 `alt_irk` 但无固定对端身份时，代码按「已配对」处理，首次 Pair-Verify 学到的对端标识/公钥会原子写回固定，之后严格验签。完全无身份且非迁移文件时拒绝学习信任（非 TOFU）。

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

生产实际模型：daemon 以 **root 的 systemd --user 服务**运行（低权限隔离未完成，见 SECURITY.md）。以下命令以 root 登录 VPS 执行；普通用户部署需把配对文件路径与权限相应调整，未实测。

```bash
# 1. 主 service（unit 内 ExecStart=/usr/bin/iphone-control daemon，
#    EnvironmentFile=-%h/.config/iphone-control/env，- 表示文件不存在不报错）
mkdir -p ~/.config/systemd/user
cp deploy/iphone-control.service ~/.config/systemd/user/iphone-control.service

# 2. 环境变量文件（脱敏示例 examples/env.example，替换 100.x.x.x 与 UDID）
mkdir -p ~/.config/iphone-control
cp examples/env.example ~/.config/iphone-control/env
chmod 600 ~/.config/iphone-control/env
# 编辑 ~/.config/iphone-control/env 填真实值，切勿提交到 Git

# 3. HEVC 开关 drop-in（可选，见第 7 节）
mkdir -p ~/.config/systemd/user/iphone-control.service.d
cp deploy/hevc.conf.example ~/.config/systemd/user/iphone-control.service.d/hevc.conf
# 编辑 hevc.conf 填真实 ICTL_DIRECT_IP / ICTL_EXPECTED_UDID

# 4. 配对文件权限（见第 2 节）
sudo install -d -m700 /var/lib/iphone-control
# /var/lib/iphone-control/rp-pairing.plist 须为 0600

# 5. 启用与开机自启
systemctl --user daemon-reload
systemctl --user enable --now iphone-control
sudo loginctl enable-linger "$USER"   # 开机自启、无需登录
systemctl --user status iphone-control  # 验证
```

## 7. HEVC 截图与 PNG 回退

`ICTL_LATEST_FRAME=1` 启用 HEVC 关键帧截图（默认关）：截图时请求新关键帧、等待帧更新、本地离线解码（半尺寸）。解码失败自动回退 PNG。数据来源：隔离测试（独立 data-dir/socket、候选 binary）压等待后 2.09–3.16 秒、图约 73 KB，加请求新关键帧后稳定 2.5–3 秒、图约 58 KB；部署生产并开启开关后，稳定连接下多次实测约 2.5–3 秒（隧道重连时出现过 8–11 秒）。PNG 原路径十几秒。样本量有限，非性能保证。异常时删除 drop-in 并重启即回退：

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
rm ~/.config/systemd/user/iphone-control.service
rm -rf ~/.config/systemd/user/iphone-control.service.d
systemctl --user daemon-reload
sudo rm /usr/bin/iphone-control
# 配对文件与环境变量含敏感材料，按需手动删除：
# sudo rm -rf /var/lib/iphone-control ~/.config/iphone-control
```

## 附录：环境变量清单

以下为全部用户设置与通知变量（权威清单在 `crates/ictl-protocol/src/env.rs`，模板见 `packaging/env.example` 与 `examples/env.example`）。云端部署常用项见上文各节，其余为上游本地部署的设置，云端可留空用默认值。

- `IPHONE_UDID`
- `SCREEN_W`
- `SCREEN_H`
- `RESIGN_CHECK_HOURS`
- `RESIGN_MIN_DAYS`
- `ICTL_WIFI_HANDOFF_SECS`
- `ICTL_WIFI_DISCOVERY`
- `IPHONE_CONTROL_HID_IDLE_SECS`
- `IPHONE_CONTROL_AX_TIMEOUT_MS`
- `IPHONE_CONTROL_TAP_KNOWN`
- `IPHONE_CONTROL_TYPE_KEYS`
- `OFFLINE_ALERT_MIN`
- `ICTL_DATA_DIR`
- `ICTL_SOCKET`
- `ICTL_LOG`
- `ICTL_ANISETTE_URL`
- `ICTL_DDI_URL`
- `ICTL_DDI_DIR`
- `ICTL_FFMPEG`
- `ICTL_WDA_UNSIGNED`
- `ICTL_IOS_BACKEND`
- `IPHONE_CONTROL_DISPLAY`
- `IPHONE_CONTROL_LANG`
- `IPHONE_CONTROL_DEV_TOOLS`
- `ICTL_LATEST_FRAME`
- `ICTL_DIRECT_IP`
- `ICTL_RP_ADDR`
- `ICTL_RP_PORT`
- `ICTL_RP_PAIRING_FILE`
- `ICTL_RP_HOST`
- `ICTL_RP_LOG`
- `ICTL_EXPECTED_UDID`
- `TG_BOT_TOKEN`
- `TG_CHAT_ID`
- `BARK_SERVER`
- `BARK_KEY`
- `IPHONE_CONTROL_VIEWER_PORT`
- `IPHONE_CONTROL_VIEWER_LAN`
- `IPHONE_CONTROL_VIEWER_LAN_HOSTS`
- `IPHONE_CONTROL_VIEWER_MCP`
- `IPHONE_CONTROL_VIEWER_TLS`
- `IPHONE_CONTROL_VIEWER_TLS_CERT`
- `IPHONE_CONTROL_VIEWER_TLS_KEY`
- `IPHONE_CONTROL_VIEWER_CODEC`
- `IPHONE_CONTROL_VIEWER_QP`
- `IPHONE_CONTROL_CODEX_MODEL`
- `IPHONE_CONTROL_CODEX_EFFORT`
- `IPHONE_CONTROL_CODEX_BASE_URL`
- `IPHONE_CONTROL_CODEX_API_KEY`
- `IPHONE_CONTROL_INSTANCE`
- `IPHONE_CONTROL_URL`
- `IPHONE_CONTROL_CA`
- `IPHONE_CONTROL_VIEWER_TOKEN`
