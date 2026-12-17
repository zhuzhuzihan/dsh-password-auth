# dsh-password-auth

给 **DeepSeek Harness 0.3+** 的 Web 访问加一层**账号密码登录**：手机、平板、局域网里的其它电脑打开 DSH 时先看到登录页，登录后直接进入界面——不需要 launch token，不需要「Connect to this Host」设备授权，也不需要额外跑一个反向代理。

```sh
dsh plugin --profile web add https://github.com/zhuzhuzihan/dsh-password-auth/releases/latest/download/dsh-password-auth.tgz
dsh-password-auth user add zihan      # 交互式输入密码两次
```

之后打开 `http://<局域网IP>:<端口>/`，输入账号密码即可。

## 它解决什么

DSH 自带两种进入方式：

- **launch token**：`dsh web` 启动时打印一次性 URL，重启就换一条，手机上每次都要重新拼链接
- **设备授权**：「Connect to this Host」页面，绑定浏览器设备后长期有效，但每台设备第一次都要走一遍

本插件在 Host 的认证栈里追加一个**密码 provider**：凭正确密码签发的 cookie 等同于 owner 身份，一次登录 30 天有效，重启 `dsh web` 也不会失效。

## 安装

```sh
# 从 release 装
dsh plugin --profile web add https://github.com/zhuzhuzihan/dsh-password-auth/releases/latest/download/dsh-password-auth.tgz

# 或本地 tgz
npm pack --ignore-scripts
dsh plugin --profile web add file:./dsh-password-auth-0.1.0.tgz
```

安装后**重启 `dsh web`**（host 插件不会热加载）：

```sh
systemctl restart dsh-web    # 或你启动 dsh web 的方式
```

## 与授权页的关系

默认（`standalone: false`）不替换 DSH 的授权页，而是**合并**：Host 第一次被访问时，插件向本机取一份它自己的授权页 markup 并缓存，之后每次把「账号密码」表单追加到同一张卡片里——所以用户看到的是一个页面，里面既有输 token / 扫码配对，也有账号密码。

`standalone: true` 时退回插件自绘的独立登录页（同样使用 Host 的字体、圆角与 `light-dark()` 配色），适合 DSH 改版导致 markup 对不上时兜底。

## 设置页

装好以后打开 **设置 → 密码登录**（设置页里的一段卡片），可以直接：

- 卡片文案跟随 **DSH 的语言设置**（中文 / 英文；切换后即时刷新）
- 开关「启用密码登录」与「允许 Basic Auth」
- 添加账号、给账号改密码、删除账号（改密码会让该账号的旧登录立刻失效）
- 调整登录有效期、失败上限与锁定时长
- **登录记录**：最近 20 条登录成功 / 密码错误 / 锁定 / 账号变更
- 明文 HTTP 时显示安全提醒
- 「全部下线」——bump epoch，让所有设备已签发的 cookie 立即失效

改动即时生效（Host 端有 1 秒配置缓存），不需要重启。命令行与设置页读写同一份配置，两种方式可以混用。

## 账号管理

```sh
dsh-password-auth user add <用户名>          # 新建（交互输入密码）
dsh-password-auth passwd <用户名>            # 改密
dsh-password-auth remove <用户名>            # 删除
dsh-password-auth status                    # 查看用户与配置路径
dsh-password-auth logout-all                # 让所有已签发的登录立即失效
dsh-password-auth enable | disable          # 整体开关
```

脚本里可以 `--password <值>` 跳过交互；`DSH_HOME` 会像 DSH 一样被尊重。

配置与密钥落在 Harness 数据目录（默认 `~/.dsh`），权限 `0600`：

| 文件 | 内容 |
|---|---|
| `dsh-password-auth.json` | 用户列表（scrypt 哈希）、cookie 有效期、限流参数、epoch |
| `dsh-password-auth.secret` | cookie 签名密钥（32 字节，首次自动生成） |

## 行为

| 请求 | 结果 |
|---|---|
| `GET /` 无 cookie | **与 DSH 授权页同页**：取 Host 自己的授权 markup（token 输入 + 设备配对脚本），在卡片末尾追加「账号密码」表单；`Accept-Language` 决定表单文案 |
| `GET /?token=…`（launch token） | 交给 Host 自己兑换（不拦）；兑换成功后 Host 种下自己的浏览器 cookie |
| 带 Host 已登录 cookie（token 链接 / 扫码配对） | 由 `connection.authentication` 里的其它 provider 放行，不再要求密码 |
| `POST /__dsh-password-auth/login` 正确密码 | `302 /` + `Set-Cookie: dsh_pw=…`（HttpOnly、SameSite=Lax、30 天） |
| `POST …/login` 错误密码 | 401 + 中文错误；连续 5 次锁定 5 分钟（429） |
| 带有效 cookie 的任意请求 | 以 **owner** 身份放行（provider 认领） |
| `Authorization: Basic …` 正确 | 同上，适合 curl / 脚本 |
| `Authorization: Basic …` 错误 | 401 + `WWW-Authenticate`（不会返回登录页） |
| `GET /__dsh-password-auth/logout` | 清 cookie 并回到 `/` |

## 安全

- 密码用 **scrypt**（N=32768, r=8, p=1）+ 16 字节盐存储，比对走 `timingSafeEqual`
- 密码策略：≥8 位，不得等于/包含用户名、不得是常见弱口令或重复字符
- 每个账号带 `version`：改密码自增，旧 cookie 立即失效
- 登录审计写入 `$DSH_HOME/dsh-password-auth-audit.jsonl`（1 MB 轮转，0600）
- cookie 只含 `{用户名, 过期时间, epoch, jti}`，HMAC-SHA256 签名；改一个字节即失效
- 登录表单带绑定客户端地址的 CSRF token（30 分钟有效）
- 登录页含 CSP：`default-src 'none'; style-src 'unsafe-inline'; form-action 'self'`
- 失败限流按客户端地址；`logout-all` 通过 epoch 让全部旧 cookie 失效
- 日志只记用户名与结果，不记密码或 cookie

**明文 HTTP 下 cookie 仍可能被同网段嗅探**。DSH 支持 `dsh web --tls-cert/--tls-key`，正式使用建议上 TLS，或只在可信局域网内使用。

## 兼容性

| DSH | 结果 |
|---|---|
| 0.3.0-rc.1 及以上（`<0.4.0-0`） | 支持 |
| 0.2.x | **不支持**：那两版没有 `connection.authentication` 注册表，也没有 `engines.dsh` 之外的认证扩展点。0.2.x 请继续用 [`@smanx/dsh-proxy`](https://github.com/smanx/dsh-proxy) 的 `skipLaunchToken` |

`engines.dsh` 卡在 `<0.4.0-0`；DSH 大版本升级后需要重新验证 provider 契约。

## 与 dsh-proxy 的关系

两者不冲突，职责不同：

- **dsh-proxy**：对外端口 + Basic Auth + 转发（在 0.3 上它的 `skipLaunchToken` 已不能替代设备授权）
- **本插件**：只做认证，端口交给 DSH 自己（`dsh web --host <IP>`）

想同时要「对外端口」和「账号密码」，可以保留 dsh-proxy 做转发、把它的 Basic 关掉，让本插件处理登录。

## 卸载

```sh
dsh plugin --profile web remove dsh-password-auth
rm ~/.dsh/dsh-password-auth.json ~/.dsh/dsh-password-auth.secret
```

## 开发

```sh
npm test     # 纯函数单测：哈希、cookie、CSRF、限流
npm run check
```

## 许可

MIT
