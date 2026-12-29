# 离线协议回放回归样本集（Offline Protocol Replay Fixtures）

本目录存放 Halcyon v3.1 **离线协议回归测试集**的声明式 JSON 样本。测试入口位于 [`crates/halcyon-core/tests/protocol_replay_tests.rs`](../../protocol_replay_tests.rs)，会自动扫描本目录下全部 `*.json` 文件并拉起本地 `127.0.0.1:0` 临时回放服务器执行验证——**新增样本无需改动 Rust 代码**。

## 命名与分类约定

文件名必须以 `<kind>_` 开头，且内部 `"id"` 必须与文件名（不含 `.json`）一致：

| 前缀 / `kind` | 覆盖范围 |
|---|---|
| `portal_*.json` | `eportal` / `eportal_legacy` / `acsetting` / `drcom` / `srun` / `ruijie` 登录、注销、`loadConfig` 前缀策略、`chkstatus` / `rad_user_info` / `getOnlineUserInfo` 账期、失败分类与默认端口省略 |
| `probe_*.json` | 联网探测（HTTP 204、302 门户重定向、GBK HTML/JS 劫持页、正常网页防误报、同主机 HTTPS 升级边界） |
| `discovery_*.json` | 门户自动发现（302 劫持参数捕获、`eportal` / `eportal_legacy` / `acsetting` / `drcom` / `srun` / `ruijie` 原生识别与 Dr.COM 防误判回归） |
| `selfservice_*.json` | 自助服务完整流程（免验证码登录、图形验证码 PNG 回放、在线设备与踢下线、跨源/降级重定向安全拦截、停机状态识别） |

## 样本结构简明说明

```json
{
  "schema": 1,
  "id": "portal_example",
  "kind": "portal",
  "description": "一句话说明回归场景",
  "cases": [
    {
      "id": "case_id_globally_unique",
      "description": "用例说明",
      "strict": true,
      "config": { "protocol": "eportal" },
      "options": {},
      "routes": [
        {
          "method": "GET",
          "path": "/eportal/portal/login",
          "query_contains": ["user_account="],
          "times": 1,
          "response": {
            "status": 200,
            "headers": { "Content-Type": "text/html; charset=gbk" },
            "body_note": "GBK 原文说明（便于审阅）",
            "body_base64": "..."
          }
        }
      ],
      "steps": [
        {
          "op": "login",
          "args": { "account": "20260001", "password": "demo-pass-123", "ip": "192.0.2.45", "mac": "00005e005301" },
          "expect": { "ok": true, "msg~": "成功" },
          "expect_requests": [
            { "method": "GET", "path": "/eportal/portal/login", "count": 1, "query": { "user_account": ",0,20260001" } }
          ]
        }
      ]
    }
  ]
}
```

### 模板占位符与断言语法

- **占位符**（在路由匹配、响应头、`body_text`、`args`、`expect` 与 `expect_requests` 中自动替换）：
  - `{{BASE_URL}}` → `http://127.0.0.1:<port>`
  - `{{HOST}}` → `127.0.0.1`
  - `{{PORT}}` → 当前回放服务器动态端口（在 `expect` 中作为独立字符串值时会按数字匹配）
- **响应体编码**：
  - `body_text`：UTF-8 文本，支持占位符替换；
  - `body_base64`：原始字节的 Standard Base64（用于精确表达原生 **GBK** 页面或 **PNG** 验证码字节流，与 `body_text` 互斥）。
- **`expect` 子集匹配修饰符**：
  - `"field": value`：精确匹配（对象递归做子集匹配，数组逐项子集匹配）；
  - `"field~": "子串"`（或字符串数组）：包含断言；
  - `"field!~": "子串"`：不包含断言；
  - `"field^": "前缀"`：前缀断言；
  - `"field#": N`：数组长度或字符串字符数断言。
- **`expect_requests` 请求报文断言**：支持按 `method` / `path` / `path_prefix` 筛选并校验 `count`、`none`、`query` / `query_contains` / `query_keys` / `query_keys_absent`、`form` / `form_keys` / `form_keys_absent`、`body_contains` / `body_absent`、`headers`（前缀）/ `headers_absent`。

## 隐私与脱敏硬性要求

所有样本均接受单元测试 `replay_fixture_hygiene_and_privacy` 与 CI `hygiene` job 的双重扫描，提交前必须遵守：

1. **IP 地址**：仅允许使用 RFC 5737 文档网段（`192.0.2.x`、`198.51.100.x`、`203.0.113.x`）、`2001:db8::/32`、`127.0.0.1` 或 `0.0.0.0`；严禁出现真实高校私有/公网 IP。
2. **域名**：仅允许 RFC 2606 保留域（`*.example` / `*.example.com` / `*.test`）或 `localhost` / 占位符；严禁出现真实高校 `*.edu.cn` 等域名。
3. **账号与密码**：仅使用虚构学号（`2026xxxx`）与演示密码（`demo-pass-*`）；严禁真实学号、真实密码、真实 Cookie 或 `dpapi:` 密文。
4. **MAC 地址与路径**：MAC 使用 RFC 7042 文档段 `00-00-5E-00-53-xx`（或全零）；严禁包含任何本机路径（如 `C:\Users\...`、`/home/...`）。

## 运行命令

```powershell
# 运行全部离线协议回放回归测试
cargo test -p halcyon-core --test protocol_replay_tests -- --nocapture

# 仅运行某一类回归测试
cargo test -p halcyon-core --test protocol_replay_tests replay_portal_fixtures -- --nocapture
cargo test -p halcyon-core --test protocol_replay_tests replay_probe_fixtures -- --nocapture
cargo test -p halcyon-core --test protocol_replay_tests replay_discovery_fixtures -- --nocapture
cargo test -p halcyon-core --test protocol_replay_tests replay_selfservice_fixtures -- --nocapture

# 仅运行样本格式与隐私脱敏校验
cargo test -p halcyon-core --test protocol_replay_tests replay_fixture_hygiene_and_privacy -- --nocapture
```
