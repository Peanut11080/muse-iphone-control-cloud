#!/bin/sh
# muse-iphone-control-cloud 源码构建安装（本项目版，非上游签名版）
set -eu
command -v cargo >/dev/null || { echo "需要 Rust/cargo: https://rustup.rs"; exit 1; }
command -v ffmpeg >/dev/null || echo "警告: 未找到 ffmpeg，HEVC 截图将回退 PNG"
cargo build --release
sudo install -m755 target/release/iphone-control /usr/bin/iphone-control
echo "已安装 /usr/bin/iphone-control。部署步骤见 docs/DEPLOYMENT.md"
