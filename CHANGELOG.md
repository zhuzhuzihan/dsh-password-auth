# 更新日志

## [0.4.1] - 2026-12-31

### 修复

- **修复部分手机隐私浏览器 / 插件把 `Origin` 改成 `null` 导致登录页直接报 403 `forbidden`（与密码对错无关）的问题**：0.4.0 把登录 POST 改成了 `webServer.register({ auth: "anonymous" })` 命名路由，而 DSH 0.4 Connection 的 `isTrustedRequest` 对所有路由（含 `anonymous`）都在凭据校验前检查来源，`Origin: null` 一律 403——请求根本没进密码比对（审计里也没有任何登录记录）。现改回与 Host Token 插件一致的 `webserver/request` 中间件处理登录与登出（在路由准入前处理），安全改由：
  - 绑定客户端 IP + 服务端密钥的 HMAC `_csrf` 令牌（跨站页面即使 `Origin: null` 也拿不到有效 `_csrf`，跨源读取被 SOP 拦截）
  - 显式 `sec-fetch-site: cross-site` 拒绝（返回带说明的登录页，不再给裸 `forbidden`；浏览器不发 `Sec-Fetch-*` 时不强求）
  - 每客户端地址失败限流与锁定、审计记录
  继续保护。管理 API（`/dsh-password-auth/*`）仍是 `auth: "required"` 命名路由，完整保留 Connection 的 Origin 与身份检查。

## [0.4.0] - 2026-12-29

### 变更

- **兼容 DSH 0.4**：`engines.dsh` 放宽到 `>=0.4.0-rc.1 <0.5.0-0`（此前 `0.4.0-rc.1` 启动时会因版本范围不符跳过本插件）；`engines.node` 对齐 DSH 0.4 的 `^24.22.3 || >=26.13.1`；0.3.x 环境请继续使用 `0.3.1`
- 关联服务键改用冒号形式 `connection:authentication`（`ctx.connection.authentication` 属性访问不变），不再依赖 Cordis 临时 `.` → `:` 兼容层
- **登录与登出改为正式命名路由**（`auth: "anonymous"`），由 WebServer 先执行 Connection 的 Host / Origin / `sec-fetch-site` 来源栅栏再进入 handler；管理接口显式声明 `auth: "required"`；`webserver/request` 中间件只负责文档登录墙，静态资源、`/plugins/*`、`/api/*` 直接交给 Host 路由自身的 `auth` 策略
- **路由与监听器生命周期绑定 fiber**：所有 `webServer.register` 与 `webserver/request` 监听都通过 `scope.effect` 注册并返回 disposer，插件热加载 / 卸载重挂不会触发 `webserver: duplicate exact route`（0.4 下该异常会导致 `fatal load failure` 退出进程）
- 按用户与凭据版本维护 owner Peer（`createPeer({ principal: { kind: "owner" } })`），改密码、删除账号、「全部下线」（含 CLI 跨进程 bump epoch，1 秒内）会销毁对应 Peer 并断开已建立的 WebSocket，而不仅是拒绝后续 HTTP
- 非根路径的 HTML 文档请求在未登录时 302 到 `/?next=…`，避免 Host 登录页中的 `./pairing/client.js` 与 `action="./"` 在深路径下解析错误

### 修复

- **合并授权页适配 0.4 markup 与 CSP**：抓取地址改用 `webServer.getOrigin()` 与监听器协议、携带 5 秒超时，按 origin + 60 秒 TTL 缓存；锚点兼容 `token-form` / `<dsh-device-pairing>` / `</section>`；透传 Host 的 `Content-Security-Policy` 与 `Accept-CH` 响应头
- 修复合并表单 `<form>` 与密码 `<input>` 共用 `id="dpa-password"` 的重复 id 问题（表单改为 `id="dpa-password-form"`）
- 「失败上限 / 锁定时长」在设置页保存后 1 秒内对限流器生效（此前只在启动时读取一次）；登出 cookie 补齐与登录一致的 `Secure` 判定；修复并发请求共享 `state.request` 的竞态；未设置 `DSH_HOME` 时审计日志路径与配置文件一样落到 `~/.dsh`

### 测试

- 单测扩展到 28 项：覆盖非文档透传、非根文档跳转、来源栅栏拒绝、合并页拼接与 CSP 透传，以及模拟 0.4 WebServer/Connection 下的完整登录→改密→全下线→卸载重挂流程（验证零重复路由、provider 与监听器全部清理）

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
