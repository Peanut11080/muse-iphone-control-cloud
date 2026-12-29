# Viewer 认证与权限审查

比较 `3ac5ce6` 与 `5ce0ffa`，两版 `crates/ictl-viewer/src/` 一致。下表路径均相对该目录。依据为原代码的控制流和可在临时目录、内存请求中构造的状态。未读取部署凭据，未访问设备或远程服务。

| 严重程度 | 位置 | 原行为与复现条件 | 修复 | 离线回归 |
|---|---|---|---|---|
| 高 | auth.rs 的 Auth::tokens | 加载后删除或损坏令牌文件，重读失败时仍沿用旧授权 | 清除缓存，更新代次供 MCP 清理，恢复有效文件后自动重读。变更检测纳入 ctime | store_loss_revokes_cached_access_and_recovers |
| 高 | auth.rs 的 Auth::load_for | 启动读令牌后、取文件属性前若有轮换，可能将旧令牌缓存到新版本下 | 同一打开文件读取内容与版本 | the_viewer_follows_changes_to_the_file、a_removed_token_is_noticed_within_the_same_second 覆盖轮换后的状态，具体启动时序由代码检查 |
| 高 | server.rs 的 login_gate、logged_in 与 auth.rs 的 login_cookie | 校验与签发间轮换或重建同名令牌，旧请求会按名字取得新身份的会话 | 签发时在同一锁内匹配原主体、名称和角色，失效则要求重新登录 | cookie_requires_original_login_identity |
| 中 | auth.rs 的 Auth::check_at | 同一请求带只读 Bearer 与操作 Cookie 时原先优先 Cookie。旧解析也可能在多字节字符中间切片 | 优先显式授权，不支持或错误时拒绝，经边界检查再切片，拒绝重复授权头。代理应移除其私用的 Authorization 头 | explicit_credentials_do_not_inherit_cookie_permissions |
| 中 | auth.rs 的 Entry、AuthProof | 对令牌条目或浏览器认证结果作 Debug 格式化会包含凭据，未确认曾写入实际日志 | 自定义 Debug 隐藏令牌和会话内容 | cookie_requires_original_login_identity |

离线回归命令为 `cargo test --locked --offline -p ictl-viewer auth::tests`，需预先缓存依赖。

## 剩余部署边界

- 高风险。根据 SECURITY.md 的云部署说明，root 用户服务仍有主机级权限，stdio MCP 依赖 SSH 与 Tailscale 授权。Viewer 角色只约束 HTTP。需要在隔离部署环境检查专用低权限账户、服务文件权限和访问控制策略，验证未授权账户无法打开控制套接字。实际权限未离线验证。
- 中风险。server.rs 的登录链接支持查询参数，代理若记录完整 URL 会保存令牌。为兼容现有链接保留该入口。建议采用 HTTPS 表单并禁用代理查询串日志。上线前以一次性模拟值检查代理、浏览器和访问日志，实际代理未验证。
