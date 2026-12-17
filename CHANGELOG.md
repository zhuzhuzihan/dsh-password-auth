# 更新日志

## [0.3.1] - 2026-12-17

### 修复

- **与 Host 自己的登录方式共存**：之前任何 `GET /` 都会被密码墙拦下（401），连 DSH 的 launch token 链接也会被当成文档请求挡掉（在页面里输 token 只会看到「无效或已过期」）；即使完成 token 兑换，带 Host 浏览器 cookie 的请求仍会被要求输密码。现在：
  - `GET /?token=…` 的 token 兑换交给 Host 处理
  - 携带 Host 已签发浏览器 cookie（token 链接 / 扫码配对）的请求，通过 `connection.authentication` 的其它 provider 放行，不再重复要求密码
  - 密码登录、基本认证与「密码墙」行为不变（无任何凭据仍是 401 合并登录页）

## [0.3.0] - 2026-12-14

### 新增

- **跟随 DSH 语言**：设置页文案改为通过 Host 的 `locale` 服务注册（zh / en 字典），卡片标题、开关、账号、策略、登录记录、提示全部随 DSH 的语言设置切换；语言变化时组件订阅 `locale` 并即时重渲染

### 变更

- `dsh.client.inject` 增加 `@deepseek-ai/dsh-client-locale`

## [0.2.0] - 2026-12-14

### 安全

- **改密码即踢掉旧会话**：账号新增 `version`，签发 cookie 时写入，校验时比对；`passwd` / `user add` 会自增版本，之前签发的 cookie 立刻失效，不再需要整站「全部下线」
- **密码策略收紧**：至少 8 位；不得与用户名相同、不得包含用户名、不得是常见弱口令、不得是单一重复字符。HTTP API 与 CLI 共用同一套校验
- **明文 HTTP 提醒**：设置页在非 TLS 载体下显示警告（cookie 可能被同网段嗅探），并说明 `--tls-cert/--tls-key` 的用法

### 新增

- **登录记录**：`$DSH_HOME/dsh-password-auth-audit.jsonl`（1 MB 轮转，保留 2 份，0600）。记录登录成功 / 密码错误 / 触发锁定 / 添加账号 / 修改密码 / 删除账号 / 全部下线；设置页展示最近 20 条（时间、事件、账号、来源地址）
- `GET /dsh-password-auth/audit?limit=n` 供面板读取

### 变更

- `/dsh-password-auth/status` 增加 `secure` 字段，反映当前载体是否 TLS

### 测试

- 单测 15 项（原 9 项 + 密码策略、cookie 版本、审计读写与截断容错）
- 黑盒 17 项安全用例全部通过；新增验证：改密码后旧 cookie 401、新密码可登录、弱密码被拒、审计记录落盘

## [0.1.0] - 2026-12-14

首个版本：账号密码登录（合并到 DSH 授权页）、Basic Auth、设置页、CLI、安全加固。
