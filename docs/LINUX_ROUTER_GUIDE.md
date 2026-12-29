# Halcyon Linux 与 OpenWrt 路由器部署指南

Halcyon 提供**全静态链接（musl + 内置 rustls TLS）**的 Linux 单文件无头守护进程，无需 glibc、无需 OpenSSL 动态库、零外部脚本依赖；原生通过 Linux `AF_NETLINK` 实时监听网卡/IP/路由事件实现断网秒级自愈，并内置可选的**局域网 Web 管理面板**，适合软路由、OpenWrt 路由器、开发板与无桌面 Linux 服务器长期常驻。

---

## 一、支持架构与发行包选型

先在目标设备终端执行 `uname -m` 确认 CPU 架构，再前往 [GitHub Releases](https://github.com/likeisall/Halcyon/releases/latest) 下载对应静态发行包：

| 发行包文件名 | Rust 目标三元组 | `uname -m` | 典型适用设备 |
| :--- | :--- | :--- | :--- |
| `halcyon-<version>-linux-x64.tar.gz` | `x86_64-unknown-linux-musl` | `x86_64` | x86 软路由（N100 / J4125 / PVE / ESXi）、Linux 台式机与服务器 |
| `halcyon-<version>-linux-arm64.tar.gz` | `aarch64-unknown-linux-musl` | `aarch64` / `arm64` | 主流 ARM64 路由器（MT7981 / MT7986 / Filogic、IPQ60xx / IPQ807x、RK3568、NanoPi R4S/R5S/R6S）、树莓派 3/4/5（64 位）与 ARM64 服务器 |
| `halcyon-<version>-linux-armv7.tar.gz` | `armv7-unknown-linux-musleabihf` | `armv7l` | 32 位硬浮点 ARMv7 路由器与开发板（高通 IPQ40xx、博通 BCM470x/BCM49xx 32 位、老款树莓派 2/3 32 位等） |

> [!NOTE]
> **关于 `mipsel`（如 MT7621 等老款 MIPS 路由器）的说明**：`mipsel-unknown-linux-musl` 属于 Rust Tier 3 目标（无官方预编译标准库）且与 HTTPS/TLS 加密后端 `ring` 不兼容，因此官方 CI 发行流水线**不提供 `mipsel` 架构构建**。如需路由器部署，建议使用上述 ARMv7 / ARM64 / x86_64 设备。

### 压缩包目录结构

每个 `halcyon-<version>-linux-<arch>.tar.gz` 均包含以下文件（保持 `./halcyon` 位于根目录，兼容直接解压运行）：

```text
halcyon                    # 全静态链接无头守护与 CLI 单文件
LICENSE                    # MIT 开源许可
deploy/halcyon.service     # systemd 服务单元（内置路径与权限加固）
deploy/halcyon.init        # OpenWrt procd 启动脚本（兼容 BusyBox ash）
deploy/install-linux.sh    # Linux systemd 一键安装 / 升级 / 卸载脚本
deploy/install-openwrt.sh  # OpenWrt 一键安装 / 升级 / 卸载脚本
```

---

## 二、普通 Linux（systemd）部署

适用于 Debian / Ubuntu / Arch / Fedora / Alpine（systemd）及各类 x86/ARM64 Linux 服务器或软路由。

### 1. 下载、校验并安装

```sh
# 以 linux-x64 为例，请将 <version> 与 <arch> 替换为实际版本与架构
curl -fsSLO https://github.com/likeisall/Halcyon/releases/download/v<version>/halcyon-<version>-linux-x64.tar.gz
curl -fsSLO https://github.com/likeisall/Halcyon/releases/download/v<version>/SHA256SUMS.txt

# 核对 SHA-256 哈希
grep 'halcyon-<version>-linux-x64.tar.gz' SHA256SUMS.txt | sha256sum -c -

# 解压并执行安装脚本
mkdir -p /tmp/halcyon-pkg
tar -xzf halcyon-<version>-linux-x64.tar.gz -C /tmp/halcyon-pkg
sudo sh /tmp/halcyon-pkg/deploy/install-linux.sh
```

脚本会将二进制安装至 `/usr/local/bin/halcyon`，创建权限为 `0700` 的配置目录 `/etc/halcyon`，写入 `/etc/systemd/system/halcyon.service` 并自动执行 `systemctl daemon-reload`。

> [!TIP]
> 内置 `halcyon.service` 默认启用 `NoNewPrivileges=true`、`PrivateTmp=true`、`ProtectSystem=strict`、`ProtectHome=true`、`ReadWritePaths=/etc/halcyon` 与 `UMask=0077`，仅允许守护读写 `/etc/halcyon`。

### 2. 启动与日常运维

完成第四节的账号与门户配置后启动守护：

```sh
sudo systemctl enable --now halcyon
sudo systemctl status halcyon
sudo halcyon status
journalctl -u halcyon -f
```

---

## 三、OpenWrt（procd）路由器部署

适用于刷写 OpenWrt / ImmortalWrt 的 ARM64、ARMv7 与 x86_64 路由器。

### 1. 上传或下载并安装

通过 `scp` 上传压缩包至路由器 `/tmp`，或直接在路由器 SSH 中下载（需先具备外网或局域网镜像源）：

```sh
mkdir -p /tmp/halcyon-pkg
tar -xzf /tmp/halcyon-<version>-linux-arm64.tar.gz -C /tmp/halcyon-pkg
sh /tmp/halcyon-pkg/deploy/install-openwrt.sh
rm -rf /tmp/halcyon-pkg
```

脚本会将二进制安装至 `/usr/bin/halcyon`、创建 `0700` 权限目录 `/etc/halcyon` 并写入 OpenWrt `procd` 服务脚本 `/etc/init.d/halcyon`（内置 `START=95`、`STOP=15` 与异常自动拉起 `respawn 3600 5 5`）。

### 2. 启动与日志查看

完成第四节的账号与门户配置后启动守护：

```sh
/etc/init.d/halcyon enable
/etc/init.d/halcyon start
halcyon status
logread -e halcyon
```

> [!TIP]
> Halcyon 会自动识别 OpenWrt 下的 `wan` / `br-lan` / `eth*` / `wlan*` 接口并过滤虚拟容器网卡，通过内核 `NETLINK_ROUTE` 监听链路与 IPv4 路由变化，断网或 DHCP 重拨后自动防抖重连。

---

## 四、通过 CLI 配置账号与门户

安装至 `/usr/local/bin/halcyon` 或 `/usr/bin/halcyon` 后，以 `root` 运行 CLI 时会自动使用 `/etc/halcyon` 作为数据目录（如需显式指定，可附加 `--data-dir /etc/halcyon`）。

```sh
# 1. 添加校园网账号（首条为主账号，可重复添加备选账号用于自动故障转移）
halcyon accounts add <学号> <密码> [运营商] [备注名]

# 示例：
# halcyon accounts add 20260001 'YourPass' 校园网 主账号

# 查看已保存账号（永不回显明文密码）
halcyon accounts list

# 2. 自动探测校园网门户并直接写入配置
halcyon discover --apply

# 若需查看/使用内置或外部高校预设：
halcyon presets list
halcyon presets import /etc/halcyon/my-school.json

# 3. 单次试登验证与状态检查
halcyon login --once
halcyon status
```

若配置变更发生在守护运行之后，可执行重启使其加载新配置（通过 `halcyon accounts` / `halcyon discover --apply` 且守护运行时会优先经本地 IPC 实时生效）：

- Linux systemd：`sudo systemctl restart halcyon`
- OpenWrt：`/etc/init.d/halcyon restart`

---

## 五、安全启用局域网 Web 管理面板

无头设备可通过内置的局域网 Web 管理面板在手机或电脑浏览器中查看状态、切换账号、查询自助服务与实时日志。**面板默认关闭，启用前必须先设置管理口令。**

### 1. 设置管理口令与监听地址

```sh
# 第 1 步：设置面板管理口令（8~128 位，不含控制字符；交互式输入不会回显）
halcyon web passwd

# 脚本化非交互设置可使用 --password-stdin：
# printf '%s\n' 'YourStrongPassword' | halcyon web passwd --password-stdin

# 第 2 步：绑定局域网地址并开启面板（强烈建议只绑定 LAN 口 IP！）
# OpenWrt 路由器示例（替换为路由器实际 br-lan 地址）：
halcyon web enable 192.168.1.1:17890

# Linux 主机示例（绑定局域网网卡 IP，或谨慎使用 0.0.0.0:17890 并配防火墙）：
# halcyon web enable 192.168.1.10:17890

# 第 3 步：重启服务使监听生效
# systemd:
sudo systemctl restart halcyon
# OpenWrt:
/etc/init.d/halcyon restart
```

随后在局域网设备浏览器打开 `http://192.168.1.1:17890/`，输入管理口令即可登录。

### 2. Web 面板常用运维命令

```sh
halcyon web status    # 查看配置地址、实际监听状态、口令状态与活跃会话数
halcyon web passwd    # 修改管理口令（生效后自动踢出全部旧浏览器会话）
halcyon web revoke    # 立即强制注销所有活跃浏览器会话
halcyon web disable   # 清除监听配置关闭面板（需重启服务停止监听）
```

### 3. 安全红线与防火墙配置

> [!CAUTION]
> **切勿将 `17890` 端口暴露至公网或校园网 WAN 口！**
> 局域网 Web 面板采用 HTTP 协议通信，仅适用于可信的家庭/宿舍局域网。如需跨网段远程管理，请使用 **SSH 本地端口转发**（`ssh -L 17890:127.0.0.1:17890 root@<设备地址>`，配合 `halcyon web enable 127.0.0.1:17890`）或 WireGuard 等加密隧道，严禁配置 WAN 侧端口映射。

- **OpenWrt 防火墙核查**：
  - 优先使用 `halcyon web enable <路由器LAN_IP>:17890`（如 `192.168.1.1:17890`），从监听层彻底隔离 WAN 口；
  - 确认 `/etc/config/firewall` 中 `wan` 区域保持 `option input 'REJECT'`，且不要为 `17890` 添加任何 WAN 入站放行或端口转发规则。
- **Linux 主机防火墙示例**（仅放行局域网网段访问）：
  ```sh
  # UFW 示例（按实际局域网网段调整）
  sudo ufw allow from 192.168.1.0/24 to any port 17890 proto tcp
  ```
- **远端 Web 面板安全护栏**：
  - 管理口令经 PBKDF2-HMAC-SHA256 哈希保存，接口与配置返回永不外泄哈希；登录具备按 IP 失败退避限流、`HttpOnly` + `SameSite=Strict` 会话 Cookie 及跨站 CSRF 防护；
  - 远端 Web 会话默认禁止编辑或测试本地脚本 Hook、禁止远端关闭守护、禁止拉起本机升级或扫描本地迁移目录，防止局域网内越权执行命令。

---

## 六、平滑升级与卸载

### 1. 平滑升级（无损保留配置与账号）

下载新版对应架构压缩包并校验 `SHA256SUMS.txt` 后，解压直接重新执行安装脚本即可：

- **Linux systemd**：`sudo sh ./deploy/install-linux.sh`
- **OpenWrt**：`sh ./deploy/install-openwrt.sh`

安装脚本会自动检测运行中的服务：先优雅停止旧进程、原子替换二进制与服务文件，再自动重启服务；`/etc/halcyon` 下的 `config.json`、`accounts.txt`、外部预设与 Web 管理口令将完整保留。

### 2. 卸载

使用安装包附带脚本卸载（默认**保留** `/etc/halcyon` 配置与账号目录）：

- **Linux systemd**：
  ```sh
  sudo sh ./deploy/install-linux.sh --uninstall
  ```
- **OpenWrt**：
  ```sh
  sh ./deploy/install-openwrt.sh --uninstall
  ```

若原安装包已删除，也可直接手工卸载：

```sh
# Linux systemd 手工卸载
sudo systemctl disable --now halcyon
sudo rm -f /etc/systemd/system/halcyon.service /usr/local/bin/halcyon
sudo systemctl daemon-reload

# OpenWrt 手工卸载
/etc/init.d/halcyon stop
/etc/init.d/halcyon disable
rm -f /etc/init.d/halcyon /usr/bin/halcyon
```

如需一并彻底清除账号、配置与外部预设，请手动执行：

```sh
rm -rf /etc/halcyon
```
