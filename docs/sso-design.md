# Guard-Dog SSO 架构设计方案（同主域轻量级 SSO）

> **适用场景**：同一主域名下多个自研子系统（如 `sso.example.com`、`app1.example.com`、`app2.example.com`、`admin.example.com`）的统一登录与会话管理。  
> **核心登录方式**：账号密码、手机号验证码、邮箱验证码、Passkey / WebAuthn。  
> **架构理念**：不引入 OIDC / SAML 的重型协议包袱，采用 **「同主域共享 HttpOnly Cookie + Redis 集中式会话 + 网关/轻量鉴权」** 实现高安全、低改造成本、毫秒级全局登出的单点登录系统。

---

## 1. 方案定位与核心取舍

### 1.1 为什么不直接上 OIDC？
在「同主域 + 全部自研子系统」的场景下，浏览器天然允许在根域名（`.example.com`）下共享 Cookie，且所有子系统共用同一套基础设施与信任域：

- **省去的复杂度**：无需实现 OIDC Discovery、JWKS 密钥轮换、Authorization Code / PKCE 交换、ID Token 验签、Refresh Token 家族轮换、Back-Channel Logout 回调广播等复杂协议状态机。
- **获得的直接收益**：
  1. **开发与维护极简**：1 个统一认证服务 + 1 套共享 Redis 即可支撑全站 SSO。
  2. **接入近乎零改造**：配合网关统一鉴权（如 Nginx `auth_request` / APISIX / Traefik），新业务子系统几乎不用写任何鉴权代码。
  3. **登出/踢人即时生效**：删除 Redis 中的 Session，所有子系统下一次请求立即失效，彻底解决 JWT 难以主动吊销的痛点。
- **平滑演进能力**：本方案将「用户中心 & 多种登录认证」与「会话派发」分层解耦；若未来需要跨不同主域或接入 Grafana/GitLab 等第三方开源软件，只需在现有服务上挂载一层轻量 OIDC 适配层即可，用户表和登录逻辑无需推翻重做。

---

## 2. 总体架构与域名规划

### 2.1 域名规划（示例根域：`example.com`）

| 域名 | 角色 | 说明 |
| :--- | :--- | :--- |
| `sso.example.com` | 统一认证中心 | 托管登录页、个人安全中心（改密/绑定手机邮箱/管理 Passkey/管理设备）及认证 API |
| `app1.example.com` | 业务子系统 A | 共享 `.example.com` 会话 Cookie |
| `app2.example.com` | 业务子系统 B | 共享 `.example.com` 会话 Cookie |
| `admin.example.com` | 运营后台 | 共享 `.example.com` 会话 Cookie，可叠加更高安全要求（如强制二次验证/角色校验） |
| `cdn.example-static.com` | 静态资源/UGC 独立域 | **强烈建议**：用户上传内容或不可信第三方页面务必放独立根域，避免同根域 XSS 窃取会话或发起 CSRF |

### 2.2 系统拓扑图

```text
                              用户浏览器 (HTTPS)
                     持有 Cookie: gd_sid=<opaque_token>
               (Domain=.example.com; HttpOnly; Secure; SameSite=Lax)
                                     |
          +--------------------------+--------------------------+
          |                          |                          |
          v                          v                          v
  sso.example.com            app1.example.com           app2.example.com
  (统一登录页 & 安全中心)      (业务网关 / 后端)           (业务网关 / 后端)
          |                          |                          |
          |                          +------------+-------------+
          |                                       |
          |                     [方案A] 网关 ForwardAuth / auth_request
          |                     [方案B] 子系统共享 SDK 直查 Redis / 调内网 Verify API
          v                                       v
+-------------------------------------------------------------------------+
|                        guard-dog-sso 后端服务                           |
|                                                                         |
|  [认证引擎]                                    [会话与内部鉴权]          |
|   - 密码认证 (Argon2id)                         - Session 签发/续期/销毁 |
|   - 手机号 SMS OTP                              - /internal/auth/verify |
|   - 邮箱 Email OTP                              - 设备/多端会话管理     |
|   - Passkey / WebAuthn (RP ID = example.com)    - 审计日志 & 风控限流    |
+--------------------------+-----------------------------+----------------+
                           |                             |
                           v                             v
                   +---------------+             +---------------+
                   |   MySQL 8.0   |             |     Redis     |
                   | 用户/凭证/审计 |             | Session/OTP/  |
                   |               |             | Challenge/限流 |
                   +---------------+             +---------------+
```

### 2.3 子系统校验登录态的两种模式（可并存）

- **模式 A：网关层统一拦截（推荐用于内网后台、多语言微服务）**
  - Nginx / Traefik / APISIX / Envoy 对所有受保护路由先向 `guard-dog-sso` 发起内部鉴权请求（`GET /internal/auth/verify`）。
  - 校验通过后，网关清除客户端伪造的敏感头并注入 `X-User-Id`、`X-User-Roles`、`X-Session-Id`，再转发给业务后端。
  - **优点**：Go / Java / Python / Node.js 任何语言的子系统完全零鉴权代码。
- **模式 B：子系统后端轻量校验（推荐用于需要细粒度控制的前后端分离业务）**
  - 子系统拦截器读取请求中的 `gd_sid` Cookie，直接查询只读 Redis（或通过内网调用 `guard-dog-sso` 的 `/internal/auth/verify` 接口 + 本地短缓存如 5~10 秒）。
  - **优点**：不强绑特定网关，前后端分离接口可直接返回 `401 Unauthorized` 由前端统一引导跳转。

---

## 3. 核心单点登录与登出流程

### 3.1 完整单点登录时序

1. **访问受保护子系统**：用户访问 `https://app1.example.com/dashboard`。
2. **未登录检测**：网关或 `app1` 后端检查请求未携带有效 `gd_sid` Cookie（或 Redis 中已失效）。
   - 若为页面导航请求：返回 `302 Found` 重定向至 `https://sso.example.com/login?redirect=https%3A%2F%2Fapp1.example.com%2Fdashboard`。
   - 若为 XHR / Fetch API 请求：返回 `401 Unauthorized`（JSON 体内附带登录地址），由前端执行 `window.location.href` 跳转。
3. **统一认证**：用户在 `sso.example.com` 通过「密码 / 手机 / 邮箱 / Passkey」任意一种方式完成认证。
4. **签发全局会话**：
   - 服务端生成 **256-bit 加密安全随机字符串**作为 `sid`（Opaque Token，不含明文用户信息）；
   - 将会话对象写入 Redis（`sso:sess:{sha256(sid)}`），并登记到该用户的活跃会话索引集合（`sso:user_sess:{user_id}`）；
   - 通过响应头种下共享 Cookie：
     ```http
     Set-Cookie: gd_sid=<raw_sid>; Domain=.example.com; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=604800
     ```
5. **安全回跳**：校验 `redirect` 参数合法后（必须属于受信任域名白名单），重定向回 `https://app1.example.com/dashboard`。
6. **多子系统无感通行**：
   - 用户紧接着打开 `https://app2.example.com`，浏览器自动携带 `.example.com` 下的 `gd_sid` Cookie；
   - `app2` 校验 `gd_sid` 有效，直接放行并识别出同一 `user_id`，全程无感知。

### 3.2 单点登出与强制下线

- **主动登出当前设备**：调用 `POST https://sso.example.com/api/auth/logout`
  1. 删除 Redis 中的 `sso:sess:{sha256(sid)}`；
  2. 从 `sso:user_sess:{user_id}` 集合中移除该会话 ID；
  3. 响应头返回 `Set-Cookie: gd_sid=; Domain=.example.com; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax` 清除浏览器 Cookie；
  4. **所有子系统瞬间退出登录**。
- **修改密码 / 账号封禁 / “退出所有设备”**：
  - 遍历 `sso:user_sess:{user_id}` 批量删除该用户在 Redis 中的全部 Session Key，并自增数据库 `users.session_version`。

---

## 4. 四种登录方式详细设计

**统一账号模型原则**：所有登录方式都归属到同一个全局 `users.id`。登录成功后，统一进入「创建全局会话」逻辑，保证各子系统拿到的永远是唯一用户标识。

### 4.1 账号密码登录

- **支持标识**：用户名 / 已验证手机号 / 已验证邮箱 + 密码。
- **密码存储**：使用 **Argon2id**（采用 OWASP 推荐最小安全参数：`memory=19MB (19456 KiB)`, `iterations=2`, `parallelism=1`），兼顾低内存开销与抗暴力破解能力，数据库保存标准 PHC 格式字符串（自带独立随机 Salt）。
- **防爆破与防枚举**：
  - 同一账号或同一 IP 连续失败 **5 次**触发图形/滑块人机验证；连续失败 **10 次**锁定该账号密码登录 15 分钟（写 Redis 计数器）。
  - 无论“用户不存在”还是“密码错误”，对外统一返回 `账号或密码错误`（且用户不存在时可做一次假哈希延时，防止计时侧信道攻击）。
  - 密码错误计数达到阈值或修改密码成功时，记录安全审计日志。

### 4.2 手机号验证码登录（SMS OTP）

- **发送验证码 (`POST /api/auth/sms/send`)**：
  1. 手机号标准化为 **E.164 格式**（如 `+8613800138000`）。
  2. 前置人机验证（防恶意刷短信接口）。
  3. 多维频控（Redis）：
     - 单手机号 **60 秒**冷却期；
     - 单手机号 **24 小时最多 10 条**；
     - 单 IP **每分钟最多 5 次**、每日上限控制。
  4. 使用加密安全随机数生成 6 位数字验证码，将 `HMAC-SHA256(code, server_secret)` 存入 Redis，TTL **5 分钟**，同时记录 `attempts = 0`。
- **校验登录 (`POST /api/auth/login/sms`)**：
  1. 校验失败则 `attempts + 1`；错误达到 **5 次**立刻销毁该验证码，迫使重新获取。
  2. 校验通过后立即原子删除验证码（防重放）。
  3. **未注册手机号策略（通过系统配置项控制）**：
     - `ALLOW_AUTO_REGISTER = true`（C 端）：自动创建新用户（`phone_verified = true`）并直接登录。
     - `ALLOW_AUTO_REGISTER = false`（企业内部）：拒绝登录，提示账号未开通。

### 4.3 邮箱验证码登录（Email OTP）

- **发送与校验流程**：
  - 频控与防爆破规则与 SMS OTP 一致（单邮箱 60 秒冷却、错误 5 次立即作废），TTL 放宽至 **10 分钟**（应对邮件服务器投递延迟）。
  - 邮箱统一转小写并去除首尾空格存储，验证码同样以 `HMAC-SHA256` 哈希形式存入 Redis。
- **防账号接管**：仅当现有账号的 `email_verified = true` 时，才允许通过邮箱验证码直接登入该账号。

### 4.4 Passkey / WebAuthn 登录（FIDO2 无密码）

在同主域 SSO 架构下，Passkey 体验极佳，关键在于正确配置 **`RP ID`**：

- **核心参数规范**：
  - `RP ID`：固定设为根域名 **`example.com`**（或 `sso.example.com`；建议设为 `example.com`，这样未来即使登录域名调整，用户已绑定的 Passkey 依然有效，**上线后切忌修改**）。
  - `RP Name`：`Guard Dog SSO`（或你的产品名称）。
  - `Allowed Origins`：严格限定为 `["https://sso.example.com"]`（本地开发可加 `http://localhost:端口` 或自签 HTTPS 域名）。
  - `User Handle (user.id)`：WebAuthn 规范要求以二进制字节数组标识用户，直接将 `users.id`（`BIGINT UNSIGNED`）按 8 字节大端序编码（`uint64` Big-Endian）传入即可。
- **Passkey 绑定流程（已登录用户在 `sso.example.com/security` 操作）**：
  1. 前端请求 `POST /api/auth/passkey/register/options`。
  2. 服务端生成 32 字节随机 `challenge` 写入 Redis（`sso:webauthn:reg:{user_id}:{cid}`，TTL 3 分钟），返回 `PublicKeyCredentialCreationOptions`：
     - `authenticatorSelection.residentKey = "required"`（强制生成可发现凭证，支持无用户名一键登录）
     - `authenticatorSelection.userVerification = "preferred"`
     - `excludeCredentials`：填入该用户已绑定的凭证 ID 列表，防止同一设备重复注册。
  3. 浏览器调用 `navigator.credentials.create()`，触发 Touch ID / Face ID / Windows Hello / YubiKey。
  4. 前端将结果发往 `POST /api/auth/passkey/register/verify`，服务端使用成熟 WebAuthn 库完成签名和参数校验、删除 Redis Challenge，将公钥（COSE 格式）、`credential_id`、`aaguid`、`sign_count`、`transports` 持久化到数据库。
- **Passkey 登录流程（支持一键无用户名登录 + 输入框自动填充）**：
  1. 登录页加载或点击“使用 Passkey 登录”时，调用 `POST /api/auth/passkey/login/options`。
  2. 服务端生成随机 `challenge` 存入 Redis（`sso:webauthn:auth:{challenge_id}`，TTL 3 分钟），将 `challenge_id` 写入短期 `HttpOnly` Cookie 或随响应返回；`allowCredentials` 留空以触发浏览器可发现凭证选择。
  3. 浏览器调用 `navigator.credentials.get()`（支持 `mediation: "conditional"` 实现用户名输入框聚焦时自动弹出 Passkey 提示）。
  4. 前端将 Assertion 提交至 `POST /api/auth/passkey/login/verify`，服务端执行：
     - 原子读取并删除 Redis 中的 `challenge`；
     - 用 `credential_id` 查询数据库拿到 `user_id` 和公钥；
     - 验签并核对 `rpIdHash`、`origin`、`UP/UV` 标志；
     - **克隆检测**：若凭证启用了签名计数器（`stored_sign_count > 0` 或新 `sign_count > 0`）且 `new_sign_count <= stored_sign_count`，判定存在密钥被克隆风险，拒绝登录并记录高危告警；
     - 更新 `sign_count` 与 `last_used_at`，签发 `.example.com` 全局会话 Cookie。
- **安全兜底**：允许每个用户绑定多个 Passkey（手机 + 电脑 + 备用硬件密钥）；当用户尝试解绑最后一个 Passkey 时，后端校验必须至少存在一种其他有效登录方式（密码、已验证手机号或已验证邮箱），防止账号锁死。

---

## 5. 同主域共享 Cookie 专项安全设计

相比传统单站或 OIDC，同主域共享 Cookie 有几个必须重点防守的安全面：

### 5.1 会话 Cookie 安全策略
- **不透明随机令牌**：Cookie 中只存放 32 字节以上加密随机串（Base64URL），Redis 中存储其 SHA-256 哈希对应的会话详情（即使 Redis 泄露也不会直接暴露有效 Cookie 原值）。
- **Cookie 属性**：必须同时设置 `Domain=.example.com`、`Path=/`、`HttpOnly`（防 JS 窃取）、`Secure`（仅 HTTPS 传输）、`SameSite=Lax`（抵御跨站 POST CSRF，同时保证从外部链接跳转进入子系统时能正常携带 Cookie）。
- **防会话固定（Session Fixation）**：每次登录成功或提权操作（如修改密码、绑定 Passkey），必须生成全新的 `sid` 并作废旧 `sid`。
- **双过期机制**：
  - **空闲超时（滑动过期）**：如连续 7 天无访问则自动失效（续期做节流，如距上次更新超过 15 分钟才写回 Redis，避免高频写放大）。
  - **绝对超时**：无论是否活跃，最长 30 天必须重新认证。

### 5.2 跨子域 CSRF 防护（关键）
因为 `gd_sid` 挂载在 `.example.com` 上，所有子系统及 `sso.example.com` 的**状态修改接口（`POST / PUT / PATCH / DELETE`）**必须落实以下组合防护：
1. **严格校验 `Origin` / `Referer` 头**：必须在受信任的 `https://*.example.com` 白名单内，缺失或不在白名单直接拒绝 `403`。
2. **自定义非简单请求头或 CSRF Token**：
   - 前后端分离 JSON API：要求携带自定义请求头（如 `X-Requested-With: fetch` 或 `X-CSRF-Token`）配合 `Content-Type: application/json`，触发浏览器 CORS 预检，拒绝非法来源。
   - 传统表单提交：使用与当前 `sid` 绑定的 Synchronizer CSRF Token。
3. **CORS 严禁通配**：当 `Access-Control-Allow-Credentials: true` 时，`Access-Control-Allow-Origin` 必须按精确白名单动态回显，**严禁直接反射任意请求 `Origin`**。

### 5.3 Open Redirect（开放重定向）防护
登录接口的 `?redirect=...` 参数极易被钓鱼攻击利用（如 `https://sso.example.com/login?redirect=https://evil.com`）：
- 后端必须在**展示登录页前**及**登录成功跳转前**做双重校验：
  1. 解析 URL，协议必须是 `https`（开发环境允许 `http`）；
  2. `host` 必须通过服务端 YAML 配置文件白名单校验（严格匹配 `host == "example.com" || strings.HasSuffix(host, ".example.com")` 或配置的允许子域列表，且不含 `@` 等用户信息欺骗字符）；
  3. 校验不通过时，忽略 `redirect` 参数，统一跳回默认门户首页。

### 5.4 同根域 XSS 隔离红线
由于 `.example.com` 的 Cookie 会被浏览器发送到该根域下的**所有子域**：
- 严禁在 `*.example.com` 下部署不受控的第三方服务、用户自定义 HTML 托管或存在弱口令的测试站点。
- 静态文件、用户头像/附件预览（尤其是 SVG/HTML）必须部署在**完全独立的根域名**（如 `example-cdn.com`）。

---

## 6. 核心 API 清单

### 6.1 认证中心对外 API（`https://sso.example.com/api/...`）

| 分类 | 方法与路径 | 说明 |
| :--- | :--- | :--- |
| **登录认证** | `POST /api/auth/login/password` | 账号/手机/邮箱 + 密码登录 |
| | `POST /api/auth/sms/send` | 发送登录/绑定短信验证码（需人机校验 + 限流） |
| | `POST /api/auth/login/sms` | 手机号 + 验证码登录 |
| | `POST /api/auth/email/send` | 发送邮箱验证码 |
| | `POST /api/auth/login/email` | 邮箱 + 验证码登录 |
| **Passkey** | `POST /api/auth/passkey/login/options` | 获取 Passkey 登录 Challenge |
| | `POST /api/auth/passkey/login/verify` | 验签并完成 Passkey 登录 |
| | `POST /api/auth/passkey/register/options` | （需已登录）获取绑定 Passkey 参数 |
| | `POST /api/auth/passkey/register/verify` | （需已登录）保存新 Passkey |
| | `GET /api/auth/passkeys` | 查看当前用户已绑定的 Passkey 列表 |
| | `DELETE /api/auth/passkeys/:id` | 删除指定 Passkey（保留最后一种登录方式兜底校验） |
| **会话管理** | `GET /api/auth/me` | 获取当前登录用户基本信息与权限角色 |
| | `POST /api/auth/logout` | 退出当前设备（清除全站 Cookie + 删除 Redis Session） |
| | `GET /api/auth/sessions` | 查看当前账号所有在线设备（IP、UA、登录方式、活跃时间） |
| | `DELETE /api/auth/sessions/:sid` | 远程踢掉指定设备 |
| | `POST /api/auth/logout-all` | 踢掉当前账号全部设备 |
| **账号安全** | `POST /api/account/password/change` | 修改密码（需校验旧密码或高敏二次验证，可选全端下线） |
| | `POST /api/account/password/reset` | 通过手机/邮箱验证码找回重置密码 |
| | `POST /api/account/bind/phone` | 绑定或换绑手机号 |
| | `POST /api/account/bind/email` | 绑定或换绑邮箱 |

### 6.2 内部鉴权 API（仅内网访问，禁止公网暴露）

- **`GET /internal/auth/verify`**（供 Nginx `auth_request` / 网关 ForwardAuth / 子系统后端调用）
  - **入参**：透传客户端 Cookie 中的 `gd_sid`。
  - **已登录响应**：返回 HTTP `200 OK`，并在响应头携带标准身份字段：
    ```http
    HTTP/1.1 200 OK
    X-User-Id: 10001
    X-Username: zhangsan
    X-User-Roles: admin,editor
    X-Session-Id: sess_abc123
    X-Auth-Method: passkey
    ```
  - **未登录/失效响应**：返回 HTTP `401 Unauthorized`。

---

## 7. 数据库与 Redis Schema 设计

### 7.1 MySQL 8.0 核心建表 SQL

```sql
-- 1. 用户主表
CREATE TABLE users (
    id              BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY, -- 全局唯一自增 ID
    username        VARCHAR(64) NULL UNIQUE,
    email           VARCHAR(255) NULL UNIQUE,                            -- 统一存小写
    email_verified  TINYINT(1) NOT NULL DEFAULT 0,
    phone           VARCHAR(32) NULL UNIQUE,                             -- E.164 格式，如 +8613800138000
    phone_verified  TINYINT(1) NOT NULL DEFAULT 0,
    nickname        VARCHAR(64) NOT NULL DEFAULT '',
    avatar_url      VARCHAR(512) NOT NULL DEFAULT '',
    roles           JSON NOT NULL,                                       -- 基础角色数组，如 ["user","admin"]
    status          VARCHAR(16) NOT NULL DEFAULT 'active',               -- active / disabled / locked
    session_version INT UNSIGNED NOT NULL DEFAULT 1,                     -- 改密或强制全端登出时自增
    created_at      DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    updated_at      DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 2. 密码凭证表（与主表隔离，减少敏感列暴露面）
CREATE TABLE user_passwords (
    user_id       BIGINT UNSIGNED NOT NULL PRIMARY KEY,
    password_hash VARCHAR(255) NOT NULL,                                 -- Argon2id (19MB) PHC 字符串
    updated_at    DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3) ON UPDATE CURRENT_TIMESTAMP(3),
    CONSTRAINT fk_user_passwords_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 3. Passkey / WebAuthn 凭证表
CREATE TABLE webauthn_credentials (
    id               BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
    user_id          BIGINT UNSIGNED NOT NULL,
    credential_id    VARBINARY(1024) NOT NULL,                           -- 原始 Credential ID
    public_key       BLOB NOT NULL,                                      -- COSE 格式公钥
    attestation_type VARCHAR(32) NOT NULL DEFAULT 'none',
    aaguid           CHAR(36) NULL,                                      -- 认证器厂商标识
    sign_count       BIGINT UNSIGNED NOT NULL DEFAULT 0,                 -- 防克隆计数器
    transports       JSON NOT NULL,                                      -- ["internal","hybrid","usb","nfc","ble"]
    backup_eligible  TINYINT(1) NOT NULL DEFAULT 0,
    backup_state     TINYINT(1) NOT NULL DEFAULT 0,
    device_name      VARCHAR(100) NOT NULL DEFAULT 'Passkey',
    created_at       DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    last_used_at     DATETIME(3) NULL,
    UNIQUE KEY uk_webauthn_credential_id (credential_id),
    KEY idx_webauthn_user_id (user_id),
    CONSTRAINT fk_webauthn_user FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 4. 安全审计日志表
CREATE TABLE login_audit_logs (
    id          BIGINT UNSIGNED NOT NULL AUTO_INCREMENT PRIMARY KEY,
    user_id     BIGINT UNSIGNED NULL,
    event_type  VARCHAR(32) NOT NULL,                                    -- login_success / login_failed / logout / passkey_add / pwd_change
    auth_method VARCHAR(32) NOT NULL,                                    -- password / sms / email / passkey
    ip          VARCHAR(45) NULL,                                        -- 兼容 IPv4 / IPv6
    user_agent  VARCHAR(512) NULL,
    detail      JSON NOT NULL,
    created_at  DATETIME(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
    KEY idx_audit_user_time (user_id, created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;
```

### 7.2 Redis Key 规划

| Key 模式 | 类型 | TTL | 说明 |
| :--- | :--- | :--- | :--- |
| `sso:sess:{sha256(sid)}` | Hash / JSON | 7 天（滑动） | 存 `user_id`、`roles`、`session_version`、`auth_method`、`created_at`（用于绝对超时校验）、`last_active_at`、`ip`、`ua` |
| `sso:user_sess:{user_id}` | Set | 30 天 | 存该用户所有活跃会话的 `sha256(sid)`，用于在线设备展示与一键全端踢出 |
| `sso:otp:{channel}:{target}` | Hash | 5~10 分钟 | 存验证码 `hash`、`attempts`（试错次数），`channel` 为 `sms` 或 `email` |
| `sso:otp_cd:{channel}:{target}` | String | 60 秒 | 发送冷却期锁，防重复高频点击 |
| `sso:webauthn:reg:{user_id}:{cid}` | JSON | 3 分钟 | Passkey 注册 Challenge 与选项上下文，一次性消费 |
| `sso:webauthn:auth:{cid}` | JSON | 3 分钟 | Passkey 登录 Challenge 上下文，一次性消费 |
| `sso:rl:login_fail:{account}` | String | 15 分钟 | 密码登录失败次数计数，触发验证码与临时锁定 |

---

## 8. 子系统接入实战指南

### 8.1 方式一：Nginx `auth_request` 零改造接入（示例）

业务子系统（如 `app1.example.com`）只需在 Nginx 配置网关鉴权，后端直接读取 `X-User-Id` 请求头即可：

```nginx
server {
    listen 443 ssl http2;
    server_name app1.example.com;

    # 1. 内部子请求：指向 guard-dog-sso 的内网鉴权接口
    location = /_sso_verify {
        internal;
        proxy_pass http://guard-dog-sso:8080/internal/auth/verify;
        proxy_pass_request_body off;
        proxy_set_header Content-Length "";
        proxy_set_header Cookie $http_cookie;
        proxy_set_header X-Original-URI $request_uri;
        proxy_set_header X-Forwarded-Host $host;
    }

    # 2. 业务路由
    location / {
        auth_request /_sso_verify;

        # 接收认证中心返回的身份信息头
        auth_request_set $sso_user_id    $upstream_http_x_user_id;
        auth_request_set $sso_username   $upstream_http_x_username;
        auth_request_set $sso_user_roles $upstream_http_x_user_roles;

        # 未登录(401)时自动重定向到统一登录页
        error_page 401 = @sso_login;

        # 重要：用鉴权结果覆盖请求头，防止客户端伪造
        proxy_set_header X-User-Id    $sso_user_id;
        proxy_set_header X-Username   $sso_username;
        proxy_set_header X-User-Roles $sso_user_roles;

        proxy_pass http://app1-backend:3000;
    }

    location @sso_login {
        return 302 https://sso.example.com/login?redirect=$scheme://$http_host$request_uri;
    }
}
```

> **安全提醒**：`app1-backend` 只能接收来自网关的内网流量，不可绕过网关直连，否则客户端可能伪造 `X-User-Id` 头。

### 8.2 方式二：前后端分离 SPA 接入要点

1. 前端请求同主域下的任意后端 API 时（如 `app1.example.com` 调 `api.app1.example.com` 或 `sso.example.com`），配置 `fetch(..., { credentials: 'include' })` 或 Axios `withCredentials: true`。
2. 全局响应拦截器捕获 `401` 状态码后，直接跳转：
   ```ts
   const redirect = encodeURIComponent(window.location.href);
   window.location.href = `https://sso.example.com/login?redirect=${redirect}`;
   ```
3. 子系统后端中间件读取 `gd_sid` Cookie，调用 `guard-dog-sso` 内网 `/internal/auth/verify`（或直连只读 Redis 验证 `sso:sess:{sha256(sid)}`），获取当前用户上下文。

### 8.3 本地开发与 Passkey 联调方案

因为 **Secure Cookie**、**同主域多子域** 和 **WebAuthn/Passkey** 均依赖 HTTPS 与真实域名层级，推荐本地开发采用如下配置（5 分钟即可搭好）：

1. 在本地 `hosts` 文件中添加：
   ```text
   127.0.0.1 sso.local.test
   127.0.0.1 app1.local.test
   127.0.0.1 app2.local.test
   ```
2. 使用 **`mkcert`** 一键生成本地受浏览器信任的通配符 HTTPS 证书：
   ```bash
   mkcert -install
   mkcert "*.local.test" local.test
   ```
3. 本地启动一个轻量 Nginx / Caddy 反代，将三个 HTTPS 子域分别转发到本地不同端口，Cookie Domain 设为 `.local.test`，Passkey `RP ID` 设为 `local.test`，即可与生产环境 **100% 一致** 地联调单点登录与 Passkey。

---

## 9. 技术栈与工程结构

### 9.1 选定技术栈（Go 单二进制一体化方案）

- **后端语言**：Go
- **Web 框架**：`Gin` (`github.com/gin-gonic/gin`)
- **Passkey / WebAuthn**：`github.com/go-webauthn/webauthn`
- **密码哈希**：`golang.org/x/crypto/argon2`（Argon2id 19MB 参数）
- **数据库与缓存**：MySQL 8.0 (`github.com/go-sql-driver/mysql`) + Redis (`github.com/redis/go-redis/v9`)
- **统一登录页 & 安全中心前端**：React + TypeScript + Vite + Tailwind CSS，独立打包到 `web/dist/`，由 Nginx 托管静态资源并将 `/api/` 反向代理至 Go 后端。

### 9.2 一次性交付完整能力范围

- MySQL 8.0 建表迁移脚本 + 自动初始化 + Redis 集中会话管理（滑动 + 绝对双过期、多端索引、全端踢出）；
- 全部四种登录方式：账号密码（Argon2id 19MB + 防爆破锁定）、手机号 SMS OTP（限流 + 试错熔断）、邮箱 Email OTP、Passkey / WebAuthn（注册/登录/克隆检测/多设备管理与兜底）；
- 完整安全防线：`.example.com` 共享 `HttpOnly/Secure/SameSite=Lax` Cookie、跨子域 Origin/Referer + CSRF 头防护、Open Redirect 白名单校验、审计日志、在线设备管理；
- 内部鉴权端点 `GET /internal/auth/verify`（支持 Nginx `auth_request` 与子系统后端校验）、用户管理接口、Dockerfile / Docker Compose 与 Nginx 示例配置。
