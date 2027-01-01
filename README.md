<div align="center">

<br>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/icons/logo-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="assets/icons/logo-light.png">
  <img src="assets/icons/logo-light.png" width="112" height="112" alt="Halcyon">
</picture>

<h1 align="center">Halcyon</h1>

<h3>极轻常驻，断网自愈，一套内核覆盖校园网全场景。</h3>

<p>
  <strong>解压 2.7 MB · 常驻 3 MB 内存 · 关窗零渲染进程残留。</strong><br>
  以 Rust 编写的轻量级校园网自动登录与断网守护客户端，取意翠鸟（Halcyon）之灵动与「风平浪静、安稳畅通」。<br>
  内置 277+ 项高校预设与多协议自动探测，提供托盘轻量面板、无边框主窗口、Windows 系统服务与完整 CLI。
</p>

<p>
  <a href="https://github.com/likeisall/Halcyon/releases/latest"><img src="https://img.shields.io/github/v/release/likeisall/Halcyon?style=flat&label=release&labelColor=3f3f46&color=18181b" alt="Release"></a>
  <a href="https://github.com/likeisall/Halcyon/releases"><img src="https://img.shields.io/github/downloads/likeisall/Halcyon/total?style=flat&label=downloads&labelColor=3f3f46&color=18181b" alt="Downloads"></a>
  <a href="#兼容高校"><img src="https://img.shields.io/badge/schools-277%2B-0284c7?style=flat&labelColor=3f3f46" alt="277+ 高校预设"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/likeisall/Halcyon?style=flat&label=license&labelColor=3f3f46&color=18181b" alt="MIT License"></a>
  <br>
  <a href="#从源码构建"><img src="https://img.shields.io/badge/Rust-000000?style=flat&logo=rust&logoColor=white" alt="Rust"></a>
  <a href="#1-下载与启动"><img src="https://img.shields.io/badge/Windows-0078D6?style=flat&logo=data%3Aimage%2Fsvg%2Bxml%3Bbase64%2CPHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAxNCAxNCIgZmlsbD0iI2ZmZiI%2BPHBhdGggZD0iTTAgMGg2LjV2Ni41SDB6bTcuNSAwSDE0djYuNUg3LjV6TTAgNy41aDYuNVYxNEgwem03LjUgMEgxNFYxNEg3LjV6Ii8%2BPC9zdmc%2B" alt="Windows"></a>
  <a href="#linux-与路由器无头版"><img src="https://img.shields.io/badge/Linux-FCC624?style=flat&logo=linux&logoColor=black" alt="Linux"></a>
  <a href="#命令行-cli"><img src="https://img.shields.io/badge/CLI-18181b?style=flat&logo=gnubash&logoColor=white" alt="CLI"></a>
</p>

<p>
  <a href="https://github.com/likeisall/Halcyon/releases/latest">下载最新版</a> ·
  <a href="#核心特性">核心特性</a> ·
  <a href="#使用教程">使用教程</a> ·
  <a href="#兼容高校">兼容高校</a> ·
  <a href="#命令行-cli">命令行</a> ·
  <a href="#从源码构建">源码构建</a> ·
  <a href="ROADMAP.md">路线图</a>
</p>

</div>

> [!NOTE]
> **免责声明**：本项目仅用于个人校园网日常认证登录与断网重连，请遵守所在高校网络管理规定。

## 核心特性

- **极轻常驻**：守护进程与 WebView2 界面彻底分离，解压约 `2.7 MB`、常驻内存约 `3 MB`，关窗即完全退出渲染进程，闲置 CPU 接近零占用。
- **断网自愈与情境自适应**：监听网卡变动与系统休眠唤醒事件自动重连，支持多账号按优先级故障转移；按 Wi-Fi SSID / 网关网段 / 网卡自动切换门户与账号情境，离开校园网自动静默退居后台。
- **贴合校园作息**：支持多时段跨夜/按星期定时免打扰与复网准点重连、按需低余额提醒、在线设备满额策略（提示 / 自动踢旧 / 切号）及登录断网轻量脚本 Hook（服务模式自动锁定防提权）。
- **双模式运行**：默认随当前用户登录自启（零管理员权限）；可选安装 Windows 系统服务（`HalcyonService`），开机进入桌面即联网。
- **全主流协议与社区预设外置化**：内置 282 条预设（277 项高校精准预设 + 5 项通用模板），原生覆盖 `eportal`、`eportal_legacy`、`acsetting`、`drcom`、**深澜（Srun）** 与 **锐捷（Ruijie ePortal）**，并支持声明式 `custom` 自定义规则与数据目录 `presets/` 外部预设热加载、导入校验与纯净导出（详见 [社区适配指南](docs/ADAPTATION_GUIDE.md)）。
- **安全与隐私**：密码通过 Windows DPAPI 本地加密，接口与命令行永不回显明文；校园网认证与自助查询显式直连不走系统代理；诊断包自动抹除学号、密码、姓名与 IP；更新坚持手动触发并强制核对 `SHA256SUMS.txt`。
- **Linux 与路由器无头版**：提供 `x86_64` / `aarch64` / `armv7` 全静态 `musl` 单文件发行包，原生支持 `AF_NETLINK` 零轮询断网监听、`systemd` / OpenWrt `procd` 一键部署，并内置带口令鉴权与防 RCE 边界的轻量局域网 Web 管理面板（详见 [Linux 与路由器部署指南](docs/LINUX_ROUTER_GUIDE.md)）。

---

## 使用教程

### 1. 下载与启动

前往 [Releases](https://github.com/likeisall/Halcyon/releases/latest) 按需选择任意版本（Windows 11 默认内置 WebView2 Runtime）：

| 发行形态 | 文件名 | 说明 |
| :--- | :--- | :--- |
| **安装版（推荐）** | `Halcyon-<version>-win-x64-setup.exe` | 安装至 `%LocalAppData%\Programs\Halcyon`（无需管理员权限），自动创建快捷方式并支持系统「设置 → 应用」卸载；可在应用内「检查更新 → 校验并升级」核对 SHA256 后原地覆盖升级并保留配置与账号。 |
| **Scoop（本仓库 Bucket）** | `bucket/halcyon.json` | 通过包管理器安装与升级，配置与账号自动持久化在 `persist/halcyon/data`，升级无损保留。 |
| **便携免安装版** | `Halcyon-<version>-win-x64-portable.zip` | 解压到**普通权限的固定目录**（如 `D:\Apps\Halcyon\`，勿放临时或低权限沙箱目录），保持 `Halcyon.exe`、`Halcyon.com`、`WebView2Loader.dll` 同目录，双击 `Halcyon.exe` 运行。 |
| **Linux / 路由器无头版** | `halcyon-<version>-linux-{x64,arm64,armv7}.tar.gz` | 全静态 `musl` 单文件，内附 `deploy/` 一键安装脚本（`systemd` / OpenWrt `procd`），支持局域网鉴权 Web 管理面板，详见 [Linux 与路由器部署指南](docs/LINUX_ROUTER_GUIDE.md)。 |

**通过 Scoop 安装与升级（推荐终端用户）**：

```powershell
scoop bucket add halcyon https://github.com/likeisall/Halcyon
scoop install halcyon/halcyon
# 后续升级：
scoop update halcyon
```

> **Winget 说明**：每次发版自动生成标准 Winget 清单（`Halcyon-<version>-winget-manifests.zip`，PackageIdentifier `likeisall.Halcyon`），上架 `microsoft/winget-pkgs` 后即可使用 `winget install likeisall.Halcyon` 安装与升级。

> [!TIP]
> **SmartScreen 放行**：个人开源发行包未购买商业签名证书，首次运行如遇系统拦截，可先核对 Release 附带的 `SHA256SUMS.txt`：
>
> ```powershell
> Get-FileHash .\Halcyon-3.4.0-win-x64-setup.exe -Algorithm SHA256
> Get-Content .\SHA256SUMS.txt
> ```
>
> 确认哈希一致后，点击弹窗中的 **更多信息 → 仍要运行**。

**平滑升级（始终手动触发，绝不静默后台自更）**：进入 **设置 / 迁移与诊断 → 版本与更新** 点击 **检查更新**；发现新版本后，安装版可直接点击 **校验并升级**（自动核对官方 `SHA256SUMS.txt` 通过后再拉起安装向导原地覆盖升级，保留配置与账号），亦可点击 **前往下载 ↗** 或在终端执行 `Halcyon update --install` / `--download`。

### 2. 配置校园网门户

点击左下角 **设置**，切换到顶部的 **网络与门户**：

- **方式一（推荐）**：在「高校预设」搜索并选择你的学校；如果预设未固化门户 IP，直接在下方「自动探测门户」点击 **开始探测**，探测成功后点 **应用到设置**。
- **方式二（手动）**：填写门户地址、端口与认证协议；如校园网提供余额/设备查询页，填好「自助服务网址」。
- 修改完成后点击 **保存设置** 使其生效。

### 3. 添加与排序账号

1. 点击左侧栏 **账号** → 右上角 **＋ 新增账号**，填写备注、学号、运营商与密码并保存。
2. 第 1 项为主账号，其余为备选账号（主账号登录失败或欠费时自动顺延尝试）。
3. 悬停账号行左侧可拖拽排序，也可通过 `↑` `↓` 调整优先级，点击 **使用** 可立即切换当前账号。

### 4. 日常使用

- **状态**：查看联网状态、当前账号、本机 IP、实时流量与认证门户；点击「当前账号」可快速切号，点击「实时流量」可展开 48 秒实时速率折线图。
- **自助服务**：点击左侧栏 **自助服务**，按需查询账户余额、套餐流量与在线设备，支持验证码提交与强制下线其他设备（仅切入或手动刷新时查询，后台不做静默轮询）。
- **局域网**：点击左侧栏 **局域网**，按需监控本机 ICS / 移动热点、NAT 或路由器局域网下的在线终端延迟与丢包，支持设备备注、多台 Halcyon 下位机遥测聚合及「跟随上位机」协同模式。
- **日志**：按全部 / 警告 / 错误或关键词筛选运行记录，支持一键复制与导出。
- **托盘轻量面板**：左键点击右下角翠鸟托盘图标弹出轻量悬浮窗，一眼查看状态、快切账号或一键上下线；右键提供精简菜单。

### 5. 个性化、开机自启与系统服务

进入 **设置 / 常规**（所有开关即时生效）：

- **界面偏好**：支持浅色 / 深色 / 跟随系统、6 种强调色、4 档文字大小，以及状态变化桌面通知（可点 **测试…** 验证）。
- **开机自动启动（推荐）**：随当前用户登录静默启动到托盘，无需管理员权限，适合大多数用户与多人共用电脑。
- **Windows 系统服务（可选）**：仅建议**个人独享电脑**开启。点击 **安装服务** 并通过一次 UAC 授权后，开机未登录 Windows 前即可联网；桌面登录后托盘会自动退为轻量前端与服务通信，不会双开抢登。随时可点 **卸载服务** 无损退回用户模式（保留原配置与账号）。

### 6. 从旧版 CampusNet 迁移

1. 进入 **设置 / 迁移与诊断**，在「导入旧版配置」点击 **选择…** 选中旧版程序目录（兼容 WinUI 3 v2.x 与 Go v1），再点 **导入**。
2. 覆盖前会自动在当前目录生成备份；同一 Windows 用户的加密密码会自动无损迁移，无需重输。
3. 确认新版运行正常后，关闭旧版的开机自启即可。

---

## 兼容高校

Halcyon 内置 **282 条预设**（277 项高校精准预设 + 5 项通用模板），原生覆盖国内最主流的三大校园网体系与自定义规则。未在精准预设表中的高校，通常只需在「设置 → 网络与门户」点击 **开始探测**（或选用对应通用模板）即可直接联网，也可按 [社区适配指南](docs/ADAPTATION_GUIDE.md) 通过 `presets/` 外置预设 JSON 热加载与纯净导出分享。

### 支持协议与通用模板

| 认证体系 | 协议标识 | 内置通用模板 | 覆盖特征与说明 |
| :--- | :--- | :--- | :--- |
| **Dr.COM / 华为 ePortal** | `eportal` / `eportal_legacy` / `acsetting` / `drcom` | `generic-eportal` | 覆盖 `/eportal/portal/login`、`c=Portal`、`c=ACSetting`、`/drcom/login`，支持 `loadConfig` 自动识别账号前缀、HTTPS 自签名（`802`）与 `ipm` |
| **深澜（Srun3K / Srun4K）** | `srun` | `generic-srun`<br>`generic-srun-https` | 原生 `srun_bx1`（`get_challenge` + HMAC-MD5 / XXTEA / SHA-1），自动识别门户地址与 `ac_id` |
| **锐捷（Ruijie ePortal）** | `ruijie` | `generic-ruijie`<br>`generic-ruijie-https` | 原生 `/eportal/InterFace.do`，自动捕获重定向 `queryString` 并自动协商 RSA 加密 / 明文 |
| **其他自研 / 小众 Web 门户** | `custom` | 外部 `presets/*.json` | 声明式规则描述（支持 `pre_login` CSRF 提取、Cookie 透传、表单/JSON 与密码变换），无需改代码 |

### 适配高校名单

#### 1. 已内置精准预设（277 项，开箱即选）

| 协议体系 | 内置项数 | 代表高校 |
| :--- | :---: | :--- |
| **Dr.COM / 华为 ePortal** | **105 项** | 南开大学、东南大学、中南大学、华南理工大学、北京交通大学、北京科技大学、中国海洋大学、中国矿业大学、合肥工业大学、南京邮电大学、苏州大学、太原理工大学、广西大学、中国药科大学、天津科技大学等 |
| **深澜 Srun**（`srun`） | **91 项** | 清华大学、浙江大学、中国科学院大学、北京航空航天大学、北京理工大学、西安交通大学、天津大学、山东大学、哈尔滨工业大学（深圳）、兰州大学、西安电子科技大学、电子科技大学、西北农林科技大学、深圳大学（教学/办公区）等 |
| **锐捷 ePortal**（`ruijie`） | **81 项** | 武汉大学、华中科技大学、厦门大学、四川大学、哈尔滨工业大学（威海）、河海大学、上海大学、西南大学、福州大学、中国石油大学（华东）、宁波大学、湖北工业大学等 |

<details>
<summary><strong>展开查看全部 277 项内置高校精准预设明细（Dr.COM/华为 105 项 · 深澜 Srun 91 项 · 锐捷 Ruijie 81 项）</strong></summary>

<br>

| 高校 | 校区 / 范围 | 预设 ID | 协议 | 备注 |
| :--- | :--- | :--- | :--- | :--- |
| 天津科技大学 | 通用 | `tust` | `eportal` | 需自动探测或手填门户地址 |
| 重庆交通大学 | — | `cqjtu` | `eportal` | 需自动探测或手填门户地址 |
| 中国海洋大学 | — | `ouc` | `eportal` | 需自动探测或手填门户地址 |
| 延安大学 | — | `yau` | `eportal` | 需自动探测或手填门户地址 |
| 北京工业大学 | 宿舍区 | `bjut-dorm` | `eportal` | 账号常带 `@campus` 后缀 |
| 江西理工大学 | 南昌校区 | `jxust-nc` | `eportal` | 需自动探测或手填门户地址 |
| 赣州职业技术学院 | 教学楼 | `gzzy` | `eportal` | — |
| 南京理工大学紫金学院 | — | `njust-zj` | `eportal` | 需自动探测或手填门户地址 |
| 北京信息科技大学 | — | `bistu` | `eportal` | 需自动探测或手填门户地址 |
| 江西职业技术大学 | — | `jxzyjs` | `eportal` | — |
| 安徽理工大学 | 合肥校区 | `aust-hf` | `eportal` | — |
| 南京邮电大学 | — | `njupt` | `eportal` | HTTPS:802 自签名，前缀 `,0,`，电信 `@njxy` |
| 东南大学 | SEU-WLAN | `seu-wlan` | `eportal` | 一卡通号，前缀 `,0,`（SEU-ISP 多为 804 端口） |
| 南京工业大学 | — | `njtech` | `eportal` | 前缀 `,0,` |
| 广东财经大学 | 佛山校区 | `gdufe-fs` | `eportal` | 前缀 `,0,` |
| 合肥师范学院 | — | `hfnu` | `eportal` | 华为 ePortal，前缀 `,0,` |
| 绍兴大学 | — | `usx` | `eportal` | 前缀 `,0,`，未登录时探测自动捕获 AC IP |
| 深圳大学 | 宿舍区 | `szu-dorm` | `eportal` | 前缀 `,1,`（教学/办公区请选 `szu-edu`） |
| 中南大学 | — | `csu` | `eportal` | HTTPS:802 自签名 |
| 华南理工大学 | 无线 Web | `scut-wlan` | `eportal` | 需自动探测或手填门户地址（锐捷区域可选 `generic-ruijie`） |
| 北京交通大学 | — | `bjtu` | `eportal` | HTTPS:802 `login.bjtu.edu.cn` 自签名 |
| 南开大学 | — | `nankai` | `eportal` | HTTPS:804 `netauth.nankai.edu.cn` 自签名 |
| 太原理工大学 | — | `tyut` | `eportal` | HTTPS:804 `drcom.tyut.edu.cn` 自签名（HTTP 常用 803） |
| 中国药科大学 | — | `cpu` | `eportal` | `p.cpu.edu.cn:801` |
| 广西大学 | — | `gxu` | `eportal` | `172.17.0.2:801` |
| 合肥工业大学 | — | `hfut` | `eportal` | 需自动探测各校区门户地址 |
| 郑州轻工业大学 | 科学校区 | `zzuli` | `eportal` | 需自动探测当前网段门户地址 |
| 福建农林大学 | 仓山校区 | `fafu-cs` | `eportal` | 需自动探测当前网段 AC 地址 |
| 桂林电子科技大学 | — | `guet` | `eportal` | 需自动探测各校区门户地址 |
| 湖南工商大学 | — | `hutb` | `eportal` | 需自动探测门户地址 |
| 华东交通大学 | — | `ecjtu` | `eportal` | POST，需自动探测门户地址 |
| 无锡学院 | — | `wxxy` | `eportal` | `10.1.99.100:801`，支持 `@cmcc` / `@unicom` / `@telecom` |
| 徐州医科大学 | — | `xzhmu` | `eportal` | `10.10.10.2:801` |
| 常州大学 | — | `cczu` | `eportal` | `211.103.11.101:1028` |
| 重庆大学 | — | `cqu` | `eportal` | HTTPS + 802 端口，账号带 ,0, 前缀；HTTP 网关另见 10.254.7.4:801。 |
| 南京工业职业技术大学 | — | `njuit` | `eportal` | 适用于 NIIT-WIFI，HTTPS 802 端口，按运营商选择后缀。 |
| 中国海洋大学 | 西海岸校区 | `ouc-xha` | `eportal` | 西海岸校区 HTTPS 802 门户；内网直连 IP 另见 192.168.101.201:801。 |
| 湖南大学 | — | `hnu` | `eportal` | 门户域名 web.hnu.edu.cn，账号带 ,0, 前缀；电信宽带需选 @telecom。 |
| 温州科技职业学院 | 有线校园网 | `wzvtc` | `eportal` | 有线校园网 Dr.COM ePortal，账号带 ,0, 前缀。 |
| 广州医科大学 | — | `gzhmu` | `eportal` | Dr.COM ePortal 801 端口，账号带 ,0, 前缀。 |
| 四川师范大学 | 遂宁校区 | `sicnu-sn` | `eportal` | 遂宁校区 ePortal 门户，账号带 ,0, 前缀，按运营商选择后缀。 |
| 仲恺农业工程学院 | 白云校区 | `zhku-by` | `eportal` | 白云校区 Dr.COM ePortal，账号带 ,0, 前缀。 |
| 云南中医药大学 | — | `ynutcm` | `eportal` | Dr.COM ePortal 明文模式（en_md5=0），账号带 ,0, 前缀。 |
| 南京科技职业学院 | — | `njpi` | `eportal` | Dr.COM ePortal 801 端口，账号需带 ,0, 前缀。 |
| 井冈山大学 | — | `jgsu` | `eportal` | Dr.COM ePortal 801 端口，账号带 ,0, 前缀。 |
| 景德镇艺术职业大学 | — | `jingyida` | `eportal` | ePortal 801 端口，强制要求 ,0, 前缀并拼接运营商后缀；不同楼栋如 IP 不同可用自动探测确认。 |
| 陕西理工大学 | — | `snut` | `eportal` | Dr.COM ePortal 801 端口，账号带 ,0, 前缀。 |
| 湖南财政经济学院 | — | `hufe` | `eportal` | Dr.COM ePortal 801 端口，实测账号前缀为 ,3,（特殊终端域前缀）。 |
| 中国民航大学 | — | `cauc` | `eportal` | 东丽/宁河校区门户地址不同，请点击「自动探测门户」自动获取网关 IP。 |
| 广东工业大学 | 大学城校区 | `gdut` | `eportal` | 大学城校区默认网关 10.0.3.2:801；部分无线区域为 10.0.3.6:801，可用自动探测确认。 |
| 湖南师范大学 | — | `hunnu` | `eportal` | 适用于 HUNNU / HUNNU-5G 与有线校园网，默认裸学号登录。 |
| 中央财经大学 | — | `cufe` | `eportal` | Dr.COM ePortal 801 端口；如跨校区网关不同请使用自动探测。 |
| 安徽师范大学 | — | `ahnu` | `eportal` | Dr.COM ePortal 801 端口。 |
| 辽宁大学 | — | `lnu` | `eportal` | 有线校园网 Dr.COM ePortal 801 端口。 |
| 黑龙江大学 | — | `hlju` | `eportal` | Dr.COM ePortal 801 端口。 |
| 天水师范大学 | — | `tsnu` | `eportal` | 原天水师范学院；ePortal 801 明文认证（en_md5=0），亦兼容 80 端口 /drcom/login。 |
| 徐州工程学院 | — | `xzit` | `eportal` | Dr.COM 4.0 ePortal（xzit-student 无线网），按运营商拼接后缀。 |
| 扬州职业技术大学 | 高邮湖校区 | `yzpc-gyh` | `eportal` | 高邮湖校区 Dr.COM ePortal 明文认证（en_md5=0）。 |
| 长沙学院 | — | `ccsu` | `eportal` | 长沙学院（长沙大学）Dr.COM 4.0 ePortal 801 端口；亦兼容 ACSetting POST。 |
| 重庆财经职业学院 | — | `cqcfe` | `eportal` | 门户域名 login.cqcfe.com:801，Dr.COM ePortal GET 认证。 |
| 江西工业贸易职业技术学院 | — | `jxgm` | `eportal` | Dr.COM ePortal 801 端口。 |
| 石家庄职业技术学院 | — | `sjzpt` | `eportal` | Dr.COM ePortal 801 端口。 |
| 南通科技职业学院 | — | `ntst` | `eportal_legacy` | `c=Portal` + 前缀 `,0,` |
| 中国矿业大学 | — | `cumt` | `eportal_legacy` | `c=Portal` |
| 莆田学院 | — | `ptu` | `eportal_legacy` | 需自动探测或手填门户地址 |
| 安徽大学 | — | `ahu` | `eportal_legacy` | `c=Portal` |
| 湖南科技大学 | — | `hnust` | `eportal_legacy` | `login.hnust.cn:801`，`c=Portal` + 前缀 `,0,` |
| 东华理工大学 | — | `ecut` | `eportal_legacy` | Dr.COM c=Portal 旧版路径，按运营商选择后缀。 |
| 东南大学成贤学院 | — | `cxxy` | `eportal_legacy` | 适用于 Student_CX 校园网，c=Portal 路径，电信后缀为 @dianxin。 |
| 无锡科技职业学院 | — | `wxist` | `eportal_legacy` | Dr.COM c=Portal 路径，账号带 ,0, 前缀。 |
| 江苏海事职业技术学院 | — | `jmi` | `eportal_legacy` | Dr.COM + 华为 AC Portal（c=Portal 路径）；注意联通真实后缀为 @unicom（非 @lt）。 |
| 苏州城市学院 | — | `szcu` | `eportal_legacy` | Dr.COM c=Portal 路径，账号带 ,0, 前缀；亦支持 ACSetting 表单认证。 |
| 浙江工业大学 | Dr.COM 区 | `zjut-drcom` | `eportal_legacy` | c=Portal 路径 + ,0, 账号前缀；部分楼宇/校区网关可能不同，可点击自动探测确认；屏峰校区深澜认证请选 zjut-pf。 |
| 河北科技工程职业技术大学 | — | `hvute` | `eportal_legacy` | Dr.COM c=Portal 路径（801 端口）。 |
| 吉首大学 | — | `jsu` | `eportal_legacy` | Dr.COM c=Portal 路径，账号带 ,0, 前缀；若不同校区门户不同请使用自动探测。 |
| 中南大学 | 铁道校区 | `csu-td` | `eportal_legacy` | 铁道校区 c=Portal 801 网关；本校区 HTTPS 802 请选用 csu 预设。 |
| 广州理工学院 | — | `gzist` | `acsetting` | POST，未登录时探测自动捕获 AC/MAC |
| 桂林旅游学院 | — | `gltu` | `acsetting` | POST，需自动探测或手填门户地址 |
| 聊城大学 | — | `lcu` | `acsetting` | GET + 十六进制 `ipm`，电信 `@dx` / 联通 `@lt` |
| 重庆师范大学 | — | `cqnu` | `acsetting` | POST，前缀 `,0,` |
| 长沙理工大学 | — | `csust` | `acsetting` | POST，前缀 `,0,` |
| 苏州大学 | — | `suda` | `acsetting` | POST，需自动探测或手填门户地址 |
| 重庆邮电大学 | — | `cqupt` | `acsetting` | 官方默认 ACSetting POST（亦兼容 c=Portal GET），账号带 ,0, 前缀与运营商后缀。 |
| 南京工程学院 | — | `njit` | `acsetting` | ACSetting POST 认证，账号带 ,0, 前缀。 |
| 南京艺术学院 | 校园无线 | `nua-wlan` | `acsetting` | 仅适用于无线网段 Dr.COM ACSetting 认证（有线需走统一认证滑块，不适用）。 |
| 苏州科技大学 | — | `usts` | `acsetting` | Dr.COM ACSetting POST 认证（10.160.63.9:801）。 |
| 中原工学院 | — | `zut` | `acsetting` | Dr.COM ACSetting POST，网关为虚拟地址 1.1.1.1:801，账号带 ,0, 前缀。 |
| 安阳工学院 | — | `ayit` | `acsetting` | Dr.COM ACSetting 801 端口认证，账号带 ,0, 前缀。 |
| 长沙南方职业学院 | — | `csnfzy` | `acsetting` | Dr.COM ACSetting POST 认证，账号格式为 ,0,手机号@运营商。 |
| 北京交通大学 | 威海校区 | `bjtu-wh` | `acsetting` | 威海校区 web.wlan.bjtu ACSetting POST 认证；北京本部请选用 bjtu 预设。 |
| 长春理工大学 | — | `cust` | `drcom` | POST，需自动探测或手填门户地址 |
| 北京科技大学 | — | `ustb` | `drcom` | GET，需自动探测或手填门户地址 |
| 九江科技职业大学 | — | `jjkj` | `drcom` | GET，需自动探测或手填门户地址 |
| 安徽理工大学 | 淮南校区 | `aust-hn` | `drcom` | Wi-Fi 用 GET，有线可切 POST |
| 常州工学院 | — | `czu` | `drcom` | `172.19.0.1`（`/drcom/login`） |
| 北京邮电大学 | — | `bupt` | `drcom` | 经典 Dr.COM /drcom/login GET 认证（10.3.8.211）。 |
| 同济大学 | 宿舍区 | `tongji-dorm` | `drcom` | 适用于 TJ-DORM-WIFI 宿舍区经典 Dr.COM /drcom/login GET 认证。 |
| 上海工程技术大学 | — | `sues` | `drcom` | 经典 Dr.COM /drcom/login GET 认证（192.168.10.6）。 |
| 广西师范大学 | — | `gxnu` | `drcom` | HTTPS 443 端口 /drcom/login 明文认证（en_md5=0），默认裸学号无前缀。 |
| 桂林理工大学 | — | `glut` | `drcom` | 经典 Dr.COM /drcom/login GET 认证（172.16.2.2）。 |
| 桂林航天工业学院 | — | `guat` | `drcom` | 经典 Dr.COM /drcom/login GET 认证（10.1.2.3，80 端口）。 |
| 南京财经大学 | — | `nufe` | `drcom` | 经典 Dr.COM /drcom/login GET 认证（10.200.253.5）。 |
| 滁州学院 | — | `chzu` | `drcom` | 经典 Dr.COM /drcom/login POST 表单认证，请点击「自动探测门户」获取网关 IP。 |
| 浙江同济科技职业学院 | — | `zjtjxy` | `drcom` | 经典 Dr.COM /drcom/login GET 认证（10.1.3.101）。 |
| 浙江财经大学东方学院 | — | `zufe-df` | `drcom` | 经典 Dr.COM /drcom/login GET 认证（10.1.60.100）。 |
| 清华大学 | IPv4 | `tsinghua` | `srun` | HTTPS `auth4.tsinghua.edu.cn`，不同楼宇可自动探测 `ac_id` |
| 北京航空航天大学 | — | `buaa` | `srun` | HTTPS `gw.buaa.edu.cn`，Wi-Fi 常见 `ac_id=62` 可自动探测 |
| 北京理工大学 | — | `bit` | `srun` | `10.0.0.55`，支持自动探测 `ac_id` |
| 西安电子科技大学 | — | `xidian` | `srun` | HTTPS `w.xidian.edu.cn`，电信 `@dx` / 联通 `@lt` / 移动 `@yd` |
| 兰州大学 | — | `lzu` | `srun` | `10.10.0.166`，支持自动探测 `ac_id` |
| 深圳大学 | 教学/办公区 | `szu-edu` | `srun` | `net.szu.edu.cn`，深澜 Srun |
| 天津大学 | — | `tju` | `srun` | `202.113.5.130`，其他校区可自动探测 |
| 哈尔滨工业大学 | 深圳校区 | `hitsz` | `srun` | `10.248.98.2`，支持自动探测 `ac_id` |
| 山东大学 | — | `sdu` | `srun` | 需自动探测当前校区门户与 `ac_id` |
| 西安交通大学 | — | `xjtu` | `srun` | 需自动探测当前校区门户与 `ac_id` |
| 电子科技大学 | 深澜认证区 | `uestc-srun` | `srun` | 需自动探测当前校区门户与 `ac_id` |
| 中国科学院大学 | — | `ucas` | `srun` | HTTPS `portal.ucas.ac.cn`，支持自动探测 `ac_id` |
| 浙江大学 | — | `zju` | `srun` | HTTPS `net.zju.edu.cn`，支持自动探测 `ac_id` |
| 西北农林科技大学 | — | `nwafu` | `srun` | HTTPS `portal.nwafu.edu.cn`，支持自动探测 `ac_id` |
| 北京化工大学 | — | `buct` | `srun` | 需自动探测当前校区门户与 `ac_id` |
| 杭州电子科技大学 | — | `hdu` | `srun` | 需自动探测门户与 `ac_id` |
| 北京建筑大学 | — | `bucea` | `srun` | 需自动探测门户与 `ac_id` |
| 广东海洋大学 | — | `gdou` | `srun` | 需自动探测各校区门户与 `ac_id` |
| 西南石油大学 | — | `swpu` | `srun` | `172.16.245.33`，移动无线 `@yd` / 有线 `@ydyx` |
| 云南师范大学 | — | `ynnu` | `srun` | 需自动探测门户与 `ac_id` |
| 南昌工学院 | — | `ncgxy` | `srun` | HTTPS 自签名，需自动探测门户与 `ac_id` |
| 中国计量大学 | 教学区 | `cjlu` | `srun` | 需自动探测门户与 `ac_id` |
| 深圳技术大学 | — | `sztu` | `srun` | 需自动探测门户与 `ac_id` |
| 江西师范大学 | — | `jxnu` | `srun` | 需自动探测门户与 `ac_id` |
| 景德镇陶瓷大学 | — | `jcu` | `srun` | 需自动探测门户与 `ac_id` |
| 哈尔滨工业大学 | 本部（深澜） | `hit-srun` | `srun` | 哈尔滨本部 HIT-WLAN 深澜 srun_bx1（wp.hit.edu.cn，常见 ac_id=27）；如遇自签名证书可开启忽略校验，或点击「自动探测门户」；本部锐捷认证区请选 hit-ruijie。 |
| 中国人民大学 | — | `ruc` | `srun` | 深澜 srun_bx1（go.ruc.edu.cn，默认 ac_id=1）；如接入区域不同可点击「自动探测门户」。 |
| 北京师范大学 | — | `bnu` | `srun` | 深澜 srun_bx1（gw.bnu.edu.cn / 172.16.202.204）；部分网段 ac_id 可能为 39，建议点击「自动探测门户」核对。 |
| 华东师范大学 | — | `ecnu` | `srun` | 深澜 srun_bx1（login.ecnu.edu.cn，默认 ac_id=1）；如网段不同可点击「自动探测门户」。 |
| 国防科技大学 | — | `nudt` | `srun` | 深澜 srun_bx1（默认 10.20.69.103，ac_id=3）；不同校区或网段可点击「自动探测门户」。 |
| 北京协和医学院 | — | `pumc` | `srun` | 深澜 srun_bx1（go.pumc.edu.cn，ac_id=1，已默认开启忽略 HTTPS 证书校验）。 |
| 中国传媒大学 | 有线网 | `cuc` | `srun` | 宿舍及实验室有线网深澜 srun_bx1（net.cuc.edu.cn，默认 ac_id=5）；如不同网段可点击「自动探测门户」。 |
| 中国石油大学（北京） | — | `cup` | `srun` | 深澜 srun_bx1（login.cup.edu.cn，常见 ac_id=1 或 12）；如 HTTPS 不通可切 HTTP 或点击「自动探测门户」。 |
| 中国地质大学（北京） | — | `cugb` | `srun` | 深澜 srun_bx1（gw.cugb.edu.cn，兼容旧地址 202.204.105.195，ac_id=1）；如网段不同可点击「自动探测门户」。 |
| 中国地质大学（武汉） | — | `cug` | `srun` | 深澜 srun_bx1（nap.cug.edu.cn / 192.168.167.115，ac_id=1）；不同校区可点击「自动探测门户」。 |
| 中国矿业大学（北京） | — | `cumtb` | `srun` | 深澜 srun_bx1（login.cumtb.edu.cn / 10.100.90.249，ac_id=1）；如网段不同可点击「自动探测门户」。 |
| 华北电力大学 | 北京校部 | `ncepu` | `srun` | 北京校部深澜 srun_bx1（202.204.67.15，ac_id=1）；其他校区或网段请点击「自动探测门户」。 |
| 北京中医药大学 | — | `bucm` | `srun` | 深澜 srun_bx1（10.2.20.20，ac_id=9），使用校园网账号无需后缀；不同校区可点击「自动探测门户」。 |
| 北京体育大学 | — | `bsu` | `srun` | 深澜 srun_bx1（BSU 校园网，219.242.208.131，ac_id=2）；如网段不同可点击「自动探测门户」。 |
| 华中农业大学 | — | `hzau` | `srun` | 深澜 srun_bx1（rz.hzau.edu.cn，ac_id=5，已默认开启忽略 HTTPS 证书校验）；如网段不同可点击「自动探测门户」。 |
| 东北师范大学 | — | `nenu` | `srun` | 深澜 srun_bx1（iNENU，10.100.100.152，常见 ac_id=4 或 1）；若触发验证码请先在网页端登录一次，或点击「自动探测门户」。 |
| 长安大学 | — | `chd` | `srun` | 深澜 srun_bx1（beiradius.chd.edu.cn，常见 ac_id=5 或 1）；如不同校区/接入方式可点击「自动探测门户」。 |
| 南昌大学 | 宿舍区 / NCU-5G | `ncu` | `srun` | 宿舍区 NCU-5G 深澜 srun_bx1（222.204.3.154，ac_id=5）；教学区请选用 ncu-edu 预设或点击「自动探测门户」。 |
| 南昌大学 | 教学区 / NCUWLAN | `ncu-edu` | `srun` | 教学区 NCUWLAN 深澜 srun_bx1（222.204.3.221，ac_id=39），校园网账号无需后缀。 |
| 海南大学 | 深澜认证区 | `hainanu-srun` | `srun` | 深澜 srun_bx1（xyw.hainanu.edu.cn，默认 ac_id=1）；如不同校区/网段可点击「自动探测门户」；锐捷 ePortal 认证区请选 hainanu-ruijie。 |
| 新疆大学 | — | `xju` | `srun` | 深澜 srun_bx1（202.201.252.10，ac_id=4）；不同校区或运营商请核对后缀或点击「自动探测门户」。 |
| 哈尔滨工程大学 | 青岛校区 | `heu-qd` | `srun` | 青岛校区 HEU-WLAN 深澜 srun_bx1（172.24.223.3，ac_id=4），账号无需后缀；其他校区请点击「自动探测门户」。 |
| 南京信息工程大学 | 金牛湖校区 | `nuist-jnh` | `srun` | 金牛湖校区深澜 srun_bx1（10.32.2.6，ac_id=5）；其他校区或网段请点击「自动探测门户」。 |
| 河北大学 | — | `hbu` | `srun` | 深澜 srun_bx1（gate.hbu.edu.cn / gate.hbu.cn，ac_id=1）；如网段不同可点击「自动探测门户」。 |
| 北方工业大学 | — | `ncut` | `srun` | 深澜 srun_bx1（ip.ncut.edu.cn，内网解析常为 10.0.0.250，ac_id=1）；开启 TUN 代理时请将网关直连。 |
| 北京石油化工学院 | — | `bipt` | `srun` | 深澜 srun_bx1（210.31.32.126，实测默认 ac_id=4）；换网关或网段时可点击「自动探测门户」。 |
| 浙江工业大学 | 屏峰校区（深澜） | `zjut-pf` | `srun` | 屏峰校区深澜 srun_bx1（192.168.210.171，常见 ac_id=3 或 1）；朝晖/莫干山等校区请点击「自动探测门户」；Dr.COM 认证区请选 zjut-drcom。 |
| 杭州师范大学 | — | `hznu` | `srun` | 深澜 srun_bx1（172.31.1.30，ac_id=17）；宿舍有线宽带请选择对应运营商后缀，其他网段可自动探测。 |
| 温州大学 | — | `wzu` | `srun` | 深澜 srun_bx1（newauth.wzu.edu.cn，默认 ac_id=11）；如不同接入区域可点击「自动探测门户」。 |
| 浙江科技大学 | — | `zust` | `srun` | 深澜 srun_bx1（10.33.0.2，常见 ac_id=1 或 0）；如认证报错请点击「自动探测门户」核对 ac_id。 |
| 浙江农林大学 | — | `zafu` | `srun` | 深澜 srun_bx1（10.152.250.2，ac_id=1）；按运营商选择 @chinanet / @cmcc 后缀。 |
| 浙江海洋大学 | — | `zjou` | `srun` | 深澜 srun_bx1（172.16.25.20，实测 ac_id=9）；如网段不同可点击「自动探测门户」。 |
| 嘉兴大学 | — | `zjxu` | `srun` | 深澜 srun_bx1（portal.zjxu.edu.cn，ac_id=5）；如不同网段可点击「自动探测门户」。 |
| 西安建筑科技大学 | — | `xauat` | `srun` | 深澜 srun_bx1（10.99.144.34，ac_id=3）；若触发图形验证码请先在浏览器登录，不同校区可点击「自动探测门户」。 |
| 西北师范大学 | — | `nwnu` | `srun` | 深澜 srun_bx1（auth.nwnu.edu.cn，ac_id=1）；如 HTTPS 异常可切 HTTP 或点击「自动探测门户」。 |
| 西北民族大学 | — | `xbmu` | `srun` | 深澜 srun_bx1（210.26.0.56，ac_id=2）；如网段或校区不同可点击「自动探测门户」。 |
| 甘肃农业大学 | — | `gsau` | `srun` | 深澜 srun_bx1（202.201.64.139，ac_id=1）；如网段不同可点击「自动探测门户」。 |
| 西南民族大学 | — | `swun` | `srun` | 深澜 srun_bx1（211.83.241.102，ac_id=1）；请按所属运营商选择对应后缀，不同校区可自动探测。 |
| 云南财经大学 | — | `ynufe` | `srun` | 深澜 srun_bx1（172.16.130.31，常见 ac_id=7 或 1）；教学/办公区选 @ynufe，宿舍选 @ctc，不同网段可自动探测。 |
| 烟台大学 | — | `ytu` | `srun` | 深澜 srun_bx1（202.194.116.116，常见 ac_id=5；部分有线网段为 10.10.184.56），建议按需点击「自动探测门户」。 |
| 青岛大学 | — | `qdu` | `srun` | 深澜 srun_bx1（默认 ac_id=4），请点击「自动探测门户」获取当前校区认证地址。 |
| 临沂大学 | — | `lyu` | `srun` | 深澜 srun_bx1（10.88.1.20，ac_id=1，有线已实测），使用学号与统一认证密码且无需后缀。 |
| 山东管理学院 | — | `sdmu` | `srun` | 深澜 srun_bx1（wlrz.sdmu.edu.cn，ac_id=1）；如不同网段可点击「自动探测门户」。 |
| 河南工业大学 | — | `haut` | `srun` | 深澜 srun_bx1（172.16.154.130，ac_id=1，适用于 STU_HAUT / HAUT 校园网）；不同网段可自动探测。 |
| 华北水利水电大学 | — | `ncwu` | `srun` | 深澜 srun_bx1（192.168.0.170，宿舍常见 ac_id=1、实验楼常见 ac_id=2）；新网段或不同区域请点击「自动探测门户」。 |
| 南阳理工学院 | — | `nyist` | `srun` | 深澜 srun_bx1（auth.nyist.edu.cn，ac_id=1）；若证书异常可开启忽略 HTTPS 校验。 |
| 郑州升达经贸管理学院 | — | `shengda` | `srun` | 深澜 srun_bx1（218.198.32.106，ac_id=1）；如网段不同可点击「自动探测门户」。 |
| 河南牧业经济学院 | 北林校区 | `hnuahe-bl` | `srun` | 北林校区 MJXY-WIFI 深澜 srun_bx1（172.30.5.200，ac_id=1）；其他校区或后缀请点击「自动探测门户」。 |
| 河南经贸职业学院 | — | `hnjm` | `srun` | 深澜 srun_bx1（10.16.1.114，有线默认 ac_id=3，无线可能为 1/2）；可点击「自动探测门户」核对。 |
| 洛阳职业技术学院 | 无线校园网 | `lypt` | `srun` | 无线校园网深澜 srun_bx1（10.100.0.18，ac_id=1，已实测通过），账号无需后缀。 |
| 南昌航空大学 | 前湖校区 | `nchu` | `srun` | 前湖校区 NCHU_Wireless 深澜 srun_bx1（10.1.88.4，ac_id=1，学生账号后缀 @stu.nchu.edu.cn，已实测）。 |
| 黄山学院 | — | `hsu` | `srun` | 深澜 srun_bx1（172.16.2.14，ac_id=1）；如不同校区/网段可点击「自动探测门户」。 |
| 湖北工业大学 | 深澜认证区 | `hbut-srun` | `srun` | 深澜 srun_bx1 认证区（202.114.177.246）；iHBUT 锐捷认证区请选用 hbut 预设，或点击「自动探测门户」。 |
| 内蒙古科技大学 | — | `imust` | `srun` | 深澜 srun_bx1（gw.imust.edu.cn，常见 ac_id=6）；如网段不同可点击「自动探测门户」。 |
| 山西工商学院 | — | `sxtbu` | `srun` | 深澜 srun_bx1（10.10.10.10，ac_id=4）；如不同网段可点击「自动探测门户」。 |
| 辽宁工程技术大学 | 葫芦岛校区 | `lntu-hld` | `srun` | 葫芦岛校区深澜 srun_bx1（10.11.22.1，ac_id=4，移动有线 @hcmcc 已实测）；阜新校区请点击「自动探测门户」。 |
| 沈阳师范大学 | — | `synu` | `srun` | 深澜 srun_bx1（192.168.88.7，常见 ac_id=14 或 1）；如不同接入区请点击「自动探测门户」。 |
| 大连大学 | — | `dlu` | `srun` | 深澜 srun_bx1（DLU 校园网，10.17.10.166，ac_id=3）；如网段不同可点击「自动探测门户」。 |
| 吉林农业大学 | — | `jlau` | `srun` | 深澜 srun_bx1（202.198.1.80，ac_id=4）；如网段不同可点击「自动探测门户」。 |
| 哈尔滨师范大学 | — | `hrbnu` | `srun` | 深澜 srun_bx1（18.255.0.2，电信/联通常见 ac_id=1，移动常见 ac_id=4）；可点击「自动探测门户」自动匹配。 |
| 黑龙江八一农垦大学 | — | `byau` | `srun` | 深澜 srun_bx1（10.1.2.1，ac_id=2）；如网段不同可点击「自动探测门户」。 |
| 哈尔滨信息工程学院 | — | `hxci` | `srun` | 深澜 srun_bx1（HXGNET-5.8G，yun.m5d.cn，ac_id=4）；请按实际账号确认是否带 @all_portal 后缀。 |
| 新疆师范大学 | — | `xjnu` | `srun` | 深澜 srun_bx1（192.168.118.51，ac_id=4）；如不同校区/网段可点击「自动探测门户」。 |
| 昌吉学院 | 新城校区 | `cjxy` | `srun` | 新城校区 CJXY-Wlan 深澜 srun_bx1（219.247.65.252，ac_id=2，已实测通过）；换接入点时请点击「自动探测门户」。 |
| 金华职业技术大学 | 金湖本部 | `jhc` | `srun` | 金湖本部有线深澜 srun_bx1（10.51.3.40，ac_id=2，电信线路已实测）；无线及其他校区可点击「自动探测门户」。 |
| 湛江市技师学院 | — | `zjjsxy` | `srun` | 深澜 srun_bx1（10.253.1.253:9090，School_wifi-5G），首次使用建议点击「自动探测门户」确认 ac_id。 |
| 华中科技大学 | — | `hust` | `ruijie` | `eportal.hust.edu.cn`，自动捕获 `queryString` 与 RSA 协商 |
| 武汉大学 | — | `whu` | `ruijie` | 需自动探测各学部网关 IP |
| 厦门大学 | — | `xmu` | `ruijie` | 需自动探测当前校区门户地址 |
| 福州大学 | — | `fzu` | `ruijie` | 需自动探测门户地址与端口（80 / 8080） |
| 四川大学 | — | `scu` | `ruijie` | 需自动探测当前校区门户地址 |
| 西南大学 | — | `swu` | `ruijie` | `222.198.127.170`，自动协商 RSA 加密 |
| 上海大学 | — | `shu` | `ruijie` | `10.10.9.9` |
| 河海大学 | — | `hhu` | `ruijie` | HTTPS `eportal.hhu.edu.cn` |
| 中国石油大学（华东） | — | `upc` | `ruijie` | `172.24.132.4` |
| 哈尔滨工业大学 | 威海校区 | `hitwh` | `ruijie` | `172.26.156.158` |
| 湖北工业大学 | — | `hbut` | `ruijie` | `172.16.54.18`（iHBUT） |
| 宁波大学 | — | `nbu` | `ruijie` | 需自动探测当前校区门户地址 |
| 华北理工大学 | — | `ncst` | `ruijie` | 锐捷 RG-SAM+，需自动探测门户地址 |
| 佛山大学 | — | `fosu` | `ruijie` | 需自动探测门户地址 |
| 重庆理工大学 | — | `cqut` | `ruijie` | 需自动探测门户地址 |
| 厦门大学嘉庚学院 | — | `xujc` | `ruijie` | `10.100.1.5` |
| 广东技术师范大学 | — | `gpnu` | `ruijie` | `10.0.6.247` |
| 江西农业大学 | — | `jxau` | `ruijie` | `10.255.240.8` |
| 重庆科技大学 | — | `cqust` | `ruijie` | 需自动探测门户地址 |
| 宜宾学院 | — | `yibinu` | `ruijie` | 需自动探测门户地址 |
| 山东农业工程学院 | — | `sdaeu` | `ruijie` | `10.22.10.82` |
| 湛江科技学院 | — | `zjkju` | `ruijie` | 需自动探测门户地址 |
| 广东科学技术职业学院 | — | `gdstvc` | `ruijie` | 需自动探测门户地址 |
| 四川大学锦江学院 | — | `scujj` | `ruijie` | `10.130.128.9` |
| 四川轻化工大学 | 宜宾校区 | `suse-yb` | `ruijie` | 需自动探测网关地址 |
| 哈尔滨工业大学 | 本部（锐捷） | `hit-ruijie` | `ruijie` | 本部锐捷 ePortal（202.118.253.94:8080 / InterFace.do），如所在区域网关不同可点击「自动探测门户」；本部深澜认证区请选 hit-srun。 |
| 大连理工大学 | — | `dlut` | `ruijie` | 锐捷 ePortal（auth.dlut.edu.cn / InterFace.do），如开发区校区为其他门户可点击「自动探测门户」。 |
| 暨南大学 | — | `jnu` | `ruijie` | 锐捷 ePortal（HTTPS webauthsa.jnu.edu.cn:8443 / InterFace.do），使用自签名证书，支持自动 RSA 加密协商。 |
| 华南农业大学 | — | `scau` | `ruijie` | 锐捷 ePortal（192.168.253.3 / InterFace.do），如多运营商可按需填写 service。 |
| 南京师范大学 | — | `njnu` | `ruijie` | 锐捷 ePortal（223.2.10.172 / InterFace.do），多运营商出口可按需填写 service。 |
| 西南交通大学 | — | `swjtu` | `ruijie` | 锐捷 ePortal（192.168.189.136 / InterFace.do），如不同校区/网段门户 IP 不同请点击「自动探测门户」。 |
| 海南大学 | 锐捷认证区 | `hainanu-ruijie` | `ruijie` | 锐捷 ePortal（xywrz.hainanu.edu.cn / InterFace.do），默认 service 为 default；深澜 Srun 认证区请选 hainanu-srun。 |
| 青海大学 | — | `qhu` | `ruijie` | 锐捷 ePortal（210.27.177.172 / InterFace.do），多出口可按需填写 service（校园联通/校园电信/校园移动/校园无线）。 |
| 西藏大学 | — | `utibet` | `ruijie` | 锐捷 ePortal（192.168.90.221 / InterFace.do），多运营商可按需配置 service（telecom/cmcc/unicom）。 |
| 中国科学院大学 | 锐捷 ePortal 认证区 | `ucas-ruijie` | `ruijie` | 锐捷 ePortal（210.77.16.21 / InterFace.do）；首次使用需先在门户网页确认网络协议书。深澜认证区请选 ucas。 |
| 电子科技大学 | 清水河校区宿舍电信 | `uestc-qsh-telecom` | `ruijie` | 清水河校区宿舍电信锐捷 ePortal（172.25.249.64 / 172.25.249.70），如网关地址有异请点「自动探测门户」；深澜区请选 uestc-srun。 |
| 广州大学 | — | `gzhu` | `ruijie` | 锐捷 ePortal（InterFace.do），请点击「自动探测门户」获取当前接入网关与动态 queryString。 |
| 华侨大学 | 厦门校区 | `hqu-xm` | `ruijie` | 厦门校区锐捷 ePortal（218.193.80.25 / InterFace.do），默认 service 为 internet；泉州校区可点「自动探测门户」。 |
| 上海海事大学 | — | `shmtu` | `ruijie` | 锐捷 ePortal（HTTPS ismu.shmtu.edu.cn:8443 / InterFace.do），默认 service 为「校园网」。 |
| 浙江理工大学 | — | `zstu` | `ruijie` | 锐捷 ePortal（ZstuWlan / InterFace.do），请点击「自动探测门户」获取当前门户地址。 |
| 扬州大学 | 经典 ePortal 门户 | `yzu` | `ruijie` | 锐捷 ePortal（InterFace.do），各网段网关不同（如 10.245.2.19/20），请点「自动探测门户」；service 可填 学校互联网服务/移动互联网服务/联通互联网服务/电信互联网服务。 |
| 燕山大学 | 经典 ePortal 门户 | `ysu` | `ruijie` | 锐捷 ePortal（auth.ysu.edu.cn / InterFace.do），service 可填 校园网/中国移动/中国联通/中国电信；若所在区域已切至 auth1.ysu.edu.cn SAM+ 5.0 CAS 门户需浏览器认证。 |
| 集美大学 | — | `jmu` | `ruijie` | 锐捷 ePortal（10.8.2.2 / 210.34.130.210 / InterFace.do），如不同网段地址有异请点「自动探测门户」；可按需填写服务名。 |
| 青岛科技大学 | — | `qust` | `ruijie` | 锐捷 ePortal（211.87.158.84 / InterFace.do），多出口可按需填写 service 代码（如 internet / local）。 |
| 西南科技大学 | — | `swust` | `ruijie` | 锐捷 ePortal（portal.swust.edu.cn / InterFace.do），支持自动捕获 queryString 与加密协商。 |
| 齐鲁工业大学 | 经典 ePortal 门户 | `qlu` | `ruijie` | 锐捷 ePortal（172.20.255.1:9090 / InterFace.do），默认 service 为 internet；若所在区域已切至 swrz.qlu.edu.cn SAM 5.0 CAS 门户需浏览器认证。 |
| 武汉纺织大学 | — | `wtu` | `ruijie` | 锐捷 ePortal（172.30.1.111 / InterFace.do），多运营商可按需填写 service（DX 电信 / YD 移动 / LT 联通）。 |
| 西华大学 | — | `xhu` | `ruijie` | 锐捷 ePortal（XHU-WLAN / InterFace.do），请点击「自动探测门户」获取当前网关，多运营商可按需填写 service。 |
| 湖南工业大学 | — | `hut` | `ruijie` | 锐捷 ePortal（172.16.32.240 / InterFace.do），如不同区域门户 IP 不同可点击「自动探测门户」。 |
| 东莞理工学院 | — | `dgut` | `ruijie` | 锐捷 ePortal（HTTPS login.dgut.edu.cn / InterFace.do），自动通过 pageInfo 协商 RSA 加密。 |
| 闽南师范大学 | — | `mnnu` | `ruijie` | 锐捷 ePortal（10.254.1.12 / InterFace.do），多套餐可按需填写 service。 |
| 信阳师范大学 | — | `xynu` | `ruijie` | 锐捷 ePortal（InterFace.do），请点击「自动探测门户」自动获取校园网门户地址。 |
| 南阳师范学院 | — | `nynu` | `ruijie` | 锐捷 RG-SAM+ ePortal（211.84.144.202 / InterFace.do），支持自动 RSA 密码加密协商。 |
| 湖南工学院 | — | `hnit` | `ruijie` | 锐捷 RG-SAM ePortal（172.16.100.200 / InterFace.do），支持自动捕获重定向参数。 |
| 河南财政金融学院 | — | `hafu` | `ruijie` | 锐捷 ePortal（172.23.0.2 / InterFace.do），如不同校区网关不同可点击「自动探测门户」。 |
| 重庆文理学院 | — | `cqwu` | `ruijie` | 锐捷 ePortal（222.179.99.144:8080 / InterFace.do），多运营商可按需配置 service。 |
| 肇庆学院 | — | `zqu` | `ruijie` | 锐捷 ePortal（10.0.1.51 / InterFace.do），支持自动捕获 queryString 与登录保活。 |
| 广州航海学院 | 电信宽带 | `gzmtu` | `ruijie` | 电信套餐锐捷 ePortal（10.10.12.13 / InterFace.do）；移动套餐为 webauth.do 协议不适用本预设。 |
| 黄淮学院 | — | `huanghuai` | `ruijie` | 锐捷 ePortal（10.100.200.3 / InterFace.do），自动通过 pageInfo 协商 RSA 加密。 |
| 泰山学院 | — | `tsu` | `ruijie` | 锐捷 ePortal（10.224.1.2 / InterFace.do），默认 service 为 internet。 |
| 河北环境工程学院 | — | `hebuee` | `ruijie` | 锐捷 ePortal（HTTPS auth.hebuee.edu.cn:8443 / InterFace.do），默认 service 为「中国电信」，可按实际运营商修改。 |
| 四川旅游学院 | — | `sctu` | `ruijie` | 锐捷 ePortal（172.16.10.76:8080 / eportal/index.jsp），多出口可按需填写 service。 |
| 宁波财经学院 | — | `nbufe` | `ruijie` | 锐捷 ePortal（10.21.5.111 / InterFace.do），默认 service 为 default。 |
| 宁波大学科学技术学院 | — | `ndky` | `ruijie` | 锐捷 ePortal（10.88.108.101 / InterFace.do），支持自动通过 pageInfo 协商 RSA 加密。 |
| 南京理工大学紫金学院 | 锐捷 ePortal 区域 | `njust-zj-ruijie` | `ruijie` | 锐捷 ePortal（172.21.2.10:8080 / InterFace.do），service 可填 移动/联通/电信；Dr.COM 区域请选 njust-zj。 |
| 重庆工程学院 | — | `cqie` | `ruijie` | 锐捷 ePortal（10.253.3.84 / InterFace.do），支持自动 RSA 加密协商，多运营商可按需填写 service。 |
| 南通理工学院 | — | `ntit` | `ruijie` | 锐捷 ePortal（sam.ntit.edu.cn / InterFace.do），支持 pageInfo 自动 RSA 加密协商。 |
| 广东东软学院 | — | `nuit` | `ruijie` | 锐捷 ePortal（172.17.211.2 / InterFace.do），如网段不同可点击「自动探测门户」，多服务可按需填 service。 |
| 广州应用科技学院 | — | `gzasc` | `ruijie` | 锐捷 ePortal（10.228.9.7 / InterFace.do），自动通过 pageInfo 协商 RSA 密码加密。 |
| 西南财经大学天府学院 | — | `tfswufe` | `ruijie` | 锐捷 ePortal（172.17.15.144 / InterFace.do），多运营商可按需配置 service（如 CMCC）。 |
| 郑州西亚斯学院 | 锐捷 ePortal 区域 | `sias` | `ruijie` | 锐捷 ePortal（172.16.200.101 / InterFace.do）；如所在楼栋为 H3C 认证区则不适用本预设。 |
| 河南开封科技传媒学院 | 复兴大道校区 | `henankc` | `ruijie` | 复兴大道校区锐捷 RG-SAM+ ePortal（10.147.103.3 / InterFace.do），支持自动 RSA 加密协商。 |
| 江西工程学院 | — | `jxue` | `ruijie` | 锐捷 ePortal（172.19.12.51 / InterFace.do），支持自动捕获 queryString 登录。 |
| 商丘学院应用科技学院 | — | `sqxy-yykj` | `ruijie` | 锐捷 ePortal（10.10.1.101 / InterFace.do），支持 pageInfo 加密协商与会话保活。 |
| 唐山工业职业技术大学 | — | `tsgzy` | `ruijie` | 锐捷 ePortal（HTTPS dl.tsgzy.edu.cn:8443 / 备用内网 172.30.0.11 / InterFace.do）。 |
| 黎明职业大学 | — | `lmu` | `ruijie` | 锐捷 ePortal（192.168.15.22 / InterFace.do），适用于有线校园网认证。 |
| 福建信息职业技术学院 | 平潭校区 | `fjpit-pt` | `ruijie` | 平潭校区锐捷 ePortal（172.16.9.11 / InterFace.do），其他校区可点击「自动探测门户」。 |
| 重庆工程职业技术学院 | — | `cqive` | `ruijie` | 锐捷 ePortal（172.17.10.100 / InterFace.do），service 可按需填写「中国移动宽带」或「中国电信宽带」。 |
| 重庆建筑工程职业学院 | — | `cqjzc` | `ruijie` | 锐捷 ePortal（172.16.2.125 / InterFace.do），支持自动捕获 queryString 与登录保活。 |
| 阳江职业技术学院 | — | `yjcollege` | `ruijie` | 锐捷 ePortal（10.20.252.12 / InterFace.do），默认 service 为「阳职院」。 |
| 泰州职业技术学院 | — | `tzpc` | `ruijie` | 锐捷 ePortal（eportal/index.jsp），请点击「自动探测门户」获取网关地址，多运营商可按需填写 service。 |

</details>

#### 2. 更多高校通用探测与社区共建

除上述 277 项内置精准预设外，全国绝大多数采用 **Dr.COM / 华为 ePortal**、**深澜 Srun（`srun_bx1`）** 或 **锐捷 ePortal（`InterFace.do`）** 体系的高校，均可通过「自动探测门户」或直接选用对应通用模板开箱接入（跑通后欢迎点击「外部预设 → 导出当前」提交 PR 补充至内置名单）：

| 协议体系 | 推荐模板 | 适用特征 |
| :--- | :--- | :--- |
| **深澜 Srun**（`srun`） | `generic-srun` / `generic-srun-https` | 采用 `/cgi-bin/get_challenge` + `srun_bx1` 认证的高校，自动识别门户与 `ac_id` |
| **锐捷 ePortal**（`ruijie`） | `generic-ruijie` / `generic-ruijie-https` | 采用 `/eportal/InterFace.do?method=login` 认证的高校，自动捕获 `queryString` 并协商 RSA/明文 |
| **Dr.COM / 华为** | `generic-eportal` | 采用新版/旧版 Dr.COM 或华为 ePortal 的高校，支持 `loadConfig` 自动探测前缀 |

> 你的学校不在列表中或探测未命中？可在「设置 → 迁移与诊断」一键导出脱敏诊断包，前往 [提交高校适配请求](https://github.com/likeisall/Halcyon/issues/new?template=school_request.yml)，或按 [社区适配指南](docs/ADAPTATION_GUIDE.md) 自行编写外部预设并提交 PR。

---

## 命令行 CLI

在终端中可直接运行 `.\Halcyon <子命令>`（自动经同目录 `Halcyon.com` 同步输出与返回退出码）：

```text
常用命令：
  status                              查看联网与守护状态
  login [--force] [--once] [--wait]   触发登录（无守护时执行单次登录）
  logout                              下线并暂停自动守护
  switch <序号|学号|名称> [--wait]    切换账号
  discover [--hint H] [--apply]       自动探测门户与自助服务
  selfservice [序号|学号] [--captcha] 查询余额、套餐与在线设备
  kick <session_id> [--uid U]         下线指定在线设备
  accounts [list|add|remove|move]     管理账号列表（永不回显密码）
  presets [关键词|list|dir|validate|import|remove|reload|export]
                                      搜索内置与外部高校预设、校验导入与纯净导出
  profiles [list|snapshot|ignore-current|remove|mode]
                                      管理多网络情境与自动静默规则
  schedule [status|quiet|policy|balance|hook]
                                      管理免打扰时段、低余额预警、设备策略与脚本 Hook
  migrate <旧版目录>                  从旧版目录安全导入（先备份）
  diag [--export [文件]]              网络诊断 / 导出脱敏诊断包
  install / uninstall                 开启 / 关闭当前用户开机自启
  service <status|install|uninstall>  管理 Windows 系统服务
  web [status|passwd|enable|disable|revoke]
                                      管理无头/路由器局域网 Web 面板与访问口令
  update [--install|--download [目录]] 手动检查更新 / SHA256 校验后升级或下载
  daemon [--headless] [--open-ui]     启动后台守护
  ui / panel                          独立打开主窗口 / 托盘轻量面板

通用选项：--json  |  --data-dir <目录>  |  --allow-multi
退出码：0 成功/在线 · 1 一般错误 · 2 参数错误 · 3 离线/未发现 · 4 已暂停/权限不足
```

---

## 从源码构建

### Windows（x64）

需安装 Rust（`x86_64-pc-windows-gnu`）与 MinGW64 `gcc` / `windres`：

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\build.ps1
```

构建产物输出至 `dist/`（含 `Halcyon\`、`Halcyon-<version>-win-x64-setup.exe`（需 Inno Setup 6）、`Halcyon-<version>-win-x64-portable.zip` 与 `SHA256SUMS.txt`）。

### Linux 与路由器无头版

如需直接在 Linux 服务器、软路由或 OpenWrt 路由器上部署预编译的全静态 `musl` 发行包与局域网 Web 管理面板，请参考 [Linux 与路由器部署指南](docs/LINUX_ROUTER_GUIDE.md)；如需本地源码编译：

```bash
cargo build --release --bin halcyon
./target/release/halcyon daemon --headless --data-dir ~/.config/halcyon
```

---

## 开源协议与致谢

- 本项目基于 [MIT License](LICENSE) 开源。
- 界面排布与交互设计的极简风格深受 **Magpie** 启发，在此致谢。
