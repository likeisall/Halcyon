# Halcyon 社区高校适配与外部预设指南

Halcyon 原生内置 **6 种校园网协议**（`eportal`、`eportal_legacy`、`acsetting`、`drcom`、`srun`、`ruijie`）以及 **声明式自定义规则协议**（`custom`），并支持从数据目录 `presets/` **热加载外部预设 JSON**。大多数高校无需修改一行 Rust 代码即可完成适配与分享。

---

## 一、快速适配流程（3 分钟）

1. **优先尝试自动探测**：在「设置 → 网络与门户 → 自动探测门户」点击 **开始探测**（或在终端运行 `Halcyon discover --apply`）。
2. **若是常见厂商（Dr.COM / 华为 / 深澜 Srun / 锐捷 ePortal）**：
   - 在界面中微调协议参数并确认登录成功；
   - 点击「外部预设与社区适配 → **导出当前**」（或运行 `Halcyon presets export --id my-school --name "示例大学" --export my-school.json`），自动生成不含账号、密码与本机 IP/MAC 的纯净预设 JSON。
3. **若是小众/自研 Web 门户**：
   - 浏览器打开认证页按 `F12`（Network），抓一次登录请求的方法、路径、参数与成功响应特征；
   - 参考下文编写 `protocol: "custom"` 外部预设 JSON，无需重新编译程序。
4. **校验并热加载**：
   - **CLI**：`Halcyon presets validate my-school.json` → `Halcyon presets import my-school.json`
   - **桌面界面**：在「设置 → 网络与门户 → 外部预设与社区适配 → **导入管理**」粘贴或选择 `.json` 文件，点击 **校验并导入**。
   - **手动放置**：直接将 `.json` 放入数据目录的 `presets/` 子目录（可用 `Halcyon presets dir` 查看路径），然后点 **重新扫描**（或 `Halcyon presets reload`）即可热生效。
   - 若外部预设与内置预设 `id` 同名，将优先采用外部版本；移除外部预设后自动回退到内置预设。

---

## 二、标准预设 JSON 结构

一个 `.json` 文件可存放 **单条预设对象 `{...}`**、**数组 `[{...}, ...]`** 或 **包装对象 `{"presets": [...]}`**。

### 示例 1：原生协议预设（深澜 / 锐捷 / Dr.COM）

```json
{
  "id": "demo-srun",
  "name": "示例大学",
  "campus": "东校区",
  "vendor": "Srun",
  "tier": "srun",
  "protocol": "srun",
  "portal_scheme": "http",
  "portal_host": "10.0.0.55",
  "portal_port": 80,
  "ac_id": "1",
  "carriers": {
    "校园网": "",
    "中国移动": "@cmcc",
    "中国联通": "@unicom"
  },
  "notes": "如门户 IP 会变化，可将 portal_host 留空并配合自动探测使用。"
}
```

### 示例 2：声明式自定义规则预设（`protocol: "custom"`）

适用于自定义表单、JSON API、带前置 CSRF Token 或需 Base64/MD5 密码变换的门户：

```json
{
  "id": "demo-custom-portal",
  "name": "示例学院",
  "campus": "教学区",
  "vendor": "Custom",
  "tier": "community",
  "protocol": "custom",
  "portal_scheme": "http",
  "portal_host": "",
  "portal_port": 80,
  "custom_rule": {
    "version": 1,
    "pre_login": {
      "method": "get",
      "path": "/portal/init",
      "extract": {
        "csrf": "name=\"csrf_token\" value=\"([^\"]+)\""
      }
    },
    "login": {
      "method": "post_json",
      "path": "/portal/api/login",
      "headers": {
        "X-Requested-With": "XMLHttpRequest"
      },
      "params": {
        "username": "{{account}}",
        "password": "{{password_b64}}",
        "ip": "{{ip}}",
        "mac": "{{mac_colon}}",
        "csrf": "{{csrf}}"
      },
      "success_status": [200],
      "success_json": { "code": "0" },
      "already_online_contains": ["already online", "已在线"],
      "hard_fail_contains": ["密码错误", "欠费"],
      "msg_json_path": "msg"
    },
    "logout": {
      "method": "get",
      "path": "/portal/api/logout",
      "query": { "ip": "{{ip}}" },
      "success_json": { "code": "0" }
    },
    "status": {
      "path": "/portal/api/status",
      "online_json": { "online": "true" },
      "uid_json_path": "user"
    },
    "detect": {
      "paths": ["/portal/init"],
      "body_contains": ["Demo Campus Portal"],
      "redirect_contains": ["/portal/init"]
    }
  }
}
```

### 支持的模板变量（`{{...}}`）

| 变量 | 含义 |
| :--- | :--- |
| `{{account}}` / `{{account_raw}}` | 带前缀账号（如 `,0,20260001@unicom`）/ 原始完整账号 |
| `{{password}}` | 原始密码（`post_json` + `body_template` 时自动做 JSON 转义） |
| `{{password_b64}}` / `{{password_md5}}` / `{{password_sha1}}` | 密码的 Base64 / 32 位小写 MD5 / 40 位小写 SHA-1 |
| `{{ip}}` / `{{ip_hex}}` | 本机 IPv4 / 8 位小写十六进制 IPv4（`ipm`） |
| `{{mac}}` / `{{mac_dash}}` / `{{mac_colon}}` | 无分隔 MAC / 短横线 MAC / 冒号 MAC |
| `{{ac_ip}}` / `{{ac_name}}` / `{{ac_id}}` / `{{service}}` | AC 参数、深澜 `ac_id`、锐捷 `service` |
| `{{portal_host}}` / `{{portal_port}}` / `{{portal_scheme}}` / `{{portal_base}}` | 当前门户地址信息 |
| `{{timestamp}}` / `{{random}}` | Unix 秒级时间戳 / 随机无符号整数 |
| `{{<自定义名>}}` | `pre_login.extract` 通过正则第 1 捕获组提取的动态变量 |

### 安全约束

- 所有 `path` 必须是以单个 `/` 开头的站内相对路径，禁止协议头（`://`）与路径穿越（`..`），请求始终严格发往用户配置的 `portal_host`。
- 禁止覆写 `Host` / `Content-Length` 请求头；所有正则由线性时间引擎 `regex-lite` 编译并在导入前预检，杜绝 ReDoS。

---

## 三、向社区提交 PR 或反馈诊断包

- **已有可用预设**：将通过 `Halcyon presets validate` 校验的预设条目追加至 `assets/presets/schools.json` 并提交 PR。
- **尚未跑通的新系统**：在「设置 → 迁移与诊断 → 网络诊断」点击 **导出脱敏包**（或 `Halcyon diag --export`），确认文件内不含个人学号、密码与敏感路径后附在 Issue 中。
- **隐私自检清单**：提交 PR 或 Issue 前，请确认不包含任何真实学号、密码、Cookie、个人 MAC/IP 及学校禁止公开的内网地址。
