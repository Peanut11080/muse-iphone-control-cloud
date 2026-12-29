# 工程验收记录

基线 main 3ac5ce6。实验 5ce0ffa 比基线多一个提交，14 个文件，未合并。全部新验证限定在本机临时文件、模拟通道和合成视频，不推断设备行为。各轮以独立分支串联，PR 为待验收草案，上一轮未通过的检查继续作为后续阻塞项。

## 第一轮

另见 [Viewer 权限](audit-security.md) 和 [脱敏自检](cloud-doctor.md)。

| 严重度 | 位置及复现 | 修改与回归 |
|---|---|---|
| 高 | ictl-device/src/rp.rs save 先写固定临时路径再 chmod。宽松 umask 下存在可读窗口，已有同名链接也会被跟随 | 复用 ictl-fs 的独占创建、0600、同步与原子替换。private_pairing_replacement_ignores_old_temp_symlink。部署仍要求可信私有父目录 |
| 中 | rp.rs 与 discovery.rs 的 attach、dial、RSD、迁移日志会插入地址、标识、路径和原始错误 | 移除上述插值，新建日志 0600，拒绝末端符号链接。通过源码检查这些调用点。其他组件和旧日志仍按敏感数据处理 |
| 中 | .gitignore 未排除迁移文件与临时副本 | 新增规则，git check-ignore 检查两种后缀 |
| 中 | daemon/src/doctor.rs 依赖运行中的服务并可显示标识，无法用作共享云部署报告 | 增加独立 deploy/doctor，tests/test_doctor.py 模拟错误、无效字段、权限、FIFO、超时和大响应，CI 锁定依赖并运行 |
