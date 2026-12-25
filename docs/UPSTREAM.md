# 上游归属与修改清单

- 上游项目：https://github.com/Derrors/iphone-control （MIT，Copyright iphone-control contributors，见 LICENSE）
- 基准版本：0.5.3，基准 commit `300074b`
- 本项目：muse-iphone-control-cloud，云端部署改造，非上游官方项目。

## 本项目新增/修改（相对基准）

- `crates/ictl-device/src/rp.rs`（新增）：Remote Pairing 直连（ICTL_DIRECT_IP/ICTL_RP_PORT 默认 49152）、LTPK Pair-Verify 严格认证、ICTL_EXPECTED_UDID 交叉校验。
- `crates/ictl-device/src/discovery.rs`、`kept.rs`、`lib.rs`、`media.rs`：直连发现与隧道保持。
- `crates/ictl-daemon/src/tools/feed_settle.rs`、`tools/mod.rs`：HEVC Latest Frame 关键帧截图（ICTL_LATEST_FRAME=1 默认关）、watched 门控修复、请求新关键帧、离线解码、PNG 回退。
- `crates/ictl-daemon/src/core.rs`、`core/dispatch.rs`：只读操作取消，断开即释放 Device 车道锁。
- `Cargo.toml`/`Cargo.lock`：idevice 改 vendor 路径依赖；repository/homepage 改本仓库。
- `vendor/idevice/`：idevice fork（基于 v0.1.68-9），LTPK 严格认证。
- `vendor/plume_core`、`vendor/plume_store`、`vendor/omnisette`、`vendor/apple-codesign`：Impactor 组件（MPL-2.0/MIT，各自 LICENSE 在目录内），上游原有路径依赖，本次补齐进仓库以便复现编译。
- 部署层文档与示例：docs/DEPLOYMENT.md、examples/、deploy/。
- 删除上游站点与签名发布工具链：landing/、website/、packaging/（保留 licenses/）、README.zh-CN.md（上游 README）。

其余 crates/apps/tests/docs 为上游原始内容，未改动核心逻辑。第三方声明见 THIRD_PARTY.md。
