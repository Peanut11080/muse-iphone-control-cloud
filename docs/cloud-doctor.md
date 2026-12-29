# 云端自检 / Local cloud diagnostics

以守护进程用户从仓库运行 `./deploy/doctor`（Linux，Python 3.10+，使用可信 PATH）。可选参数 `version` 仅检查版本，`status` 仅检查用户服务，`healthcheck` 执行全部且不输出。退出 0 表示必选检查通过，1 表示至少一项失败。每个进程最多等待 5 秒，单次结果最多 1 MiB。只输出固定标签及数字版本，不打印命令输出、异常、文件名或标识。

| 检查 | 失败时检查 |
|---|---|
| version | PATH 中应为项目的 iphone-control |
| ffmpeg | 安装 ffmpeg。仅警告，仍可使用 PNG |
| tailscale | 本机 CLI 的 BackendState 应为 Running，不检测对端、路由或 ACL |
| pairing_pins | 设置与服务相同的 ICTL_RP_PAIRING_FILE（默认 /var/lib/iphone-control/rp-pairing.plist）。检查所有者、普通文件、0600、plist 结构及双方身份字段。未首次配对、仅有迁移记录、缺少固定公钥均失败。不要删除文件或自动重新配对 |
| service | 本用户 systemd 的 iphone-control.service 应为 active |
| mcp_stdio | 检查本机 mcp --local 初始化与工具发现。不会调用工具，不验证 SSH、daemon RPC 或设备连通性 |

Run as the service user. Export the pairing path separately if customized. No shell sourcing of service files. A successful result checks local readiness only, including the shape of the pins, never their validity on a phone. The original `iphone-control doctor` queries the daemon and can expose identifiers. Do not share its raw output.
