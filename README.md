# Debian/Ubuntu  初始化套件


## 一键重装系统（`zrebuild.sh`）

单文件自包含的 Debian / Ubuntu 一键重装脚本，走 **Alpine RAMFS + 官方 Cloud Image（`qcow2` 文件复制部署）**路线，零外部脚本依赖：

- **支持系统与环境**：Debian `12` / `13`（及未来新版本/代号）、Ubuntu `24.04` / `26.04`（含 `--minimal` 及未来新版本/代号）；`x86_64`（`amd64`）/ `aarch64`（`arm64`）；UEFI / Legacy BIOS（GRUB2）；内存 ≥ `512MB`。
- **核心特性**：
  - **PTUUID 锁盘与可逆引导**：按分区表 ID 唯一锁定主盘防盘符漂移；通过 UEFI `BootNext` 或 BIOS `custom.cfg` + `grub-reboot` 一次性引导，重启前可随时执行 `reset` 彻底撤销。
  - **统一 Netplan 与原机网络精准继承**：Debian 与 Ubuntu 均统一使用 `netplan.io` + `systemd-networkd` + `systemd-resolved`，按 `match.macaddress` 匹配（不写 `set-name`）；宿主机直接从内核识别原机 `dhcp` / `static` 模式——原机 DHCP 保持 DHCP 并统一启用 `dhcp-identifier: mac`，原机静态 IP 严格保留原静态地址、`on-link` 网关并自动继承原机非回环上游 DNS，同时自动透传非标准 MTU（≠ `1500`）。
  - **Debian 标准内核**：统一安装 `linux-image-<amd64|arm64>`，避免 `cloud` 内核在 VMware / 物理机 / ARM 上掉驱动或黑屏。
  - **区域分流、APT 源解耦与临时代理**：国内装机期底座/云镜像默认 `mirror.nju.edu.cn`，且 `chroot` 装包临时加速后自动还原为官方源；如需国内日常 APT 源，可通过 `--apt-mirror <简写|主机名>` 切换；`--proxy` 全链路透传（含 Alpine `modloop` 与 `chroot` `apt`），装机完成后不在新系统持久化。
  - **默认 Swapfile**：装完自动使用 `dd` 创建 `256MB` `/swapfile`（权限 `600`）并写入 `/etc/fstab`，支持 `--swap <MB>` 调整大小或 `--swap 0` 关闭。
  - **传输安全说明**：当前不对下载的 Alpine 底座与 Cloud Image 做哈希/签名校验，完整性依赖 HTTPS 传输；Alpine 镜像站 HTTPS 不可用时会自动降级 HTTP 并显式告警。如需强校验请使用 `--img` 并自行核对。
  - **与 `vps_init.sh` 无缝衔接**：精准清理 Ubuntu 反向固件架构 GRUB/shim、`60-cloudimg-settings.conf` 与 `cloud-init`/`cloud-init-base`，SSH 配置写入低优先级 `/etc/ssh/sshd_config.d/99-zrebuild.conf`（默认 22 端口不写 `Port` 行），并禁用 `ssh.socket` 切回 `ssh.service`。
  - **引导安全与可观测**：`chroot` 前刷新 `/dev/disk/by-*` 软链、按新分区重建 `initramfs`（兼容 `dracut` / `initramfs-tools`），重启前强制校验内核、`initrd` 与 `grub.cfg` 启动项；实时双写进度至 `/dev/console` 与 `/var/log/zrebuild.log`；支持 `--hold 1`（仅进 Alpine 应急 SSH 不动盘）与 `--hold 2`（装完保留 `/os` 不自动重启）。

### 用法示例

```bash
# 无参进入交互向导
sudo ./zrebuild.sh

# 有参直跑
sudo ./zrebuild.sh debian 13 --ssh-key github:<user> --proxy http://proxy.lan:8080
sudo ./zrebuild.sh debian 13 --apt-mirror aliyun --swap 512
sudo ./zrebuild.sh ubuntu 24.04 --minimal --apt-mirror tuna --swap 0

# 重启前撤销重装引导与临时文件
sudo ./zrebuild.sh reset
```

### 常用参数

| 参数 | 说明 |
|---|---|
| `--username <name>` | 目标系统用户名（默认 `root`） |
| `--password <pass>` | 登录密码（未指定 `--ssh-key` 时生效；默认生成 16 位随机强密码） |
| `--ssh-key <key>` | 公钥串 / 本地文件 / `github:<user>` / `http(s)` URL（指定后禁用密码登录） |
| `--ssh-port <port>` | SSH 监听端口，`1..65535`（默认 `22`） |
| `--hostname <host>` | 主机名（RFC 1123，长度 ≤ 64） |
| `--dns <servers>` | 自定义 DNS（逗号或空格分隔的 IPv4 / IPv6 地址；未指定时 DHCP 由上游下发，静态 IP 自动继承原机上游 DNS） |
| `--mirror <host>` | 装机期镜像站主机名（控制 Alpine / Cloud Image，不含协议和路径，如 `mirrors.sjtug.sjtu.edu.cn`） |
| `--apt-mirror <src>` | 新系统 APT 源简写（见下表）或完整主机名；默认保留官方源（国内未指定时装机期临时加速后还原） |
| `--swap <MB>` | 新系统 `/swapfile` 大小（MB），`0` 表示不创建（默认 `256`） |
| `--proxy <url>` | HTTP/HTTPS 代理地址（如 `http://proxy.lan:8080`，仅装机期生效） |
| `--img <url>` | 自定义 Debian / Ubuntu `qcow2` / `img` 直链兜底 |
| `--minimal` | 仅 Ubuntu 生效，使用 minimal 云镜像 |
| `--hold <1\|2>` | `1`：仅进 Alpine 应急 SSH 不动盘；`2`：装完保留 `/os` 不自动重启 |

#### `--apt-mirror` 内置简写

| 简写 | 映射镜像主机名 |
|---|---|
| `aliyun` | `mirrors.aliyun.com` |
| `tencent` | `mirrors.cloud.tencent.com` |
| `tuna` / `tsinghua` | `mirrors.tuna.tsinghua.edu.cn` |
| `ustc` | `mirrors.ustc.edu.cn` |
| `bfsu` | `mirrors.bfsu.edu.cn` |
| `nju` | `mirror.nju.edu.cn` |
| `official` | 保留官方默认源 |

> 第三方重装参考：
> - 源自 `bin456789/reinstall`：`https://raw.githubusercontent.com/bin456789/reinstall/refs/heads/main/reinstall.sh`
> - 源自 `leitbogioro/Tools`：`https://raw.githubusercontent.com/leitbogioro/Tools/refs/heads/master/Linux_reinstall/InstallNET.sh`


## Debian/Ubuntu  初始化脚本

> 通过 drop-in 配置文件与多 profile 配置源管理，生成单文件部署脚本，避免直接修改系统配置。
### 文件说明

| 文件 | 用途 | 公开性 |
|---|---|---|
| `zrebuild.sh` | Debian/Ubuntu 单文件一键重装脚本（Alpine RAMFS + Cloud Image） | 公开 |
| `vps_init.sh` | 主初始化模板：多 profile、用户创建、SSH 加固、防火墙、BBR、fail2ban 等 | 公开 |
| `vps_generate.sh` | 生成器：从配置源生成单文件 `vps_deploy.sh` | 公开 |
| `vps_config.sh.example` | 配置源示例（复制为 `vps_config.sh` 填入真实值） | 公开 |
| `vps_config.sh` | 私有配置源：`common` + 多 profile 真实值 | `.gitignore` |
| `vps_deploy.sh` | 生成的单文件部署脚本（内嵌全部 profile） | `.gitignore` |
| `vps_netplan.sh` | 已废弃，仅作参考记录（网络管理从 ifupdown 切换为 netplan） | 公开 |

### Profile 说明

一份配置源可保存多套 profile，`common` 为公共层，各 profile 覆盖差异项：

- **home** — 家庭 / 局域网，经代理上网、内网 DNS（`AREA="Family"`）
- **vps** — 个人公网 VPS（`AREA="VPS"`）
- **public** — 他人所有、代为维护的公网主机（`AREA="VPS"`）



### 快速开始

#### 1. 准备配置源并生成部署脚本

```bash
cp vps_config.sh.example vps_config.sh   # 编辑填入真实值
./vps_generate.sh                        # 生成 vps_deploy.sh
```

`vps_generate.sh` 两种模式：

- **1) 生成** — 从已有 `vps_config.sh` 生成单文件 `vps_deploy.sh`。
- **2) 录入** — 交互录入 common 与多个 profile，写入 `vps_config.sh` 后可立即生成。

#### 2. 部署到目标主机

将生成的单文件 `vps_deploy.sh` copy/paste 到目标主机，以 root 运行：

```bash
./vps_deploy.sh                 # 交互选择 profile
./vps_deploy.sh --profile vps   # 直接指定 profile
```

首次使用建议按以下步骤：

```
选项 1 → First-time system setup（批量执行：用户、SSH、更新、防火墙、时区、BBR、fail2ban）
选项 6 → 配置当前用户（运行用户）的 git / SSH 公钥 / 环境
选项 7 → 验证配置
```

### 菜单详解

#### Root Permission

| 选项 | 功能 | 包含子步骤 |
|---|---|---|
| 1. First-time system setup | 完整系统初始化 | User → SSH → Update → UFW → TZ → BBR → fail2ban |
| 2. Install Docker | 安装 Docker（可选拉取常用镜像，默认 alpine） | 可选配置代理 |
| 3. Change hostname | 修改服务器主机名 | |
| 4. Adjust system services | 系统服务调优 | rc.local / systemd-resolved / Journal 日志 / sudoers / ping 权限 |
| 5. Setup fail2ban | 防暴力破解登录（SSH，经 UFW 封禁） | 复用 TRUSTED_IPS 作 ignoreip 白名单 |

#### Local Permission

| 选项 | 功能 |
|---|---|
| 6. Setup environment | 配置当前用户（运行用户）的 git、SSH 公钥、开发环境 |
| 7. Verify ENV | 查看系统版本、BBR 状态、防火墙、端口监听 |

### 配置管理

#### 配置源与占位符机制

- 公共库中的 `vps_init.sh` 使用 `__PROFILE_LIST__` / `__PROFILE_FUNCS__` 等占位符，不含真实值，可直接公开。
- 真实值集中在私有配置源 `vps_config.sh`（bash 片段，多 profile），由 `vps_generate.sh` 注入生成单文件 `vps_deploy.sh`。
- 配置源结构参见 `vps_config.sh.example`：`PROFILES=(...)` + `profile_common` + 各 `profile_<name>`。

#### Drop-in 配置文件

脚本采用现代 Linux 的 drop-in 机制，避免直接修改系统配置：

| 配置文件 | 说明 |
|---|---|
| `/etc/sudoers.d/90-user-env` | sudoers 规则（NOPASSWD、超时、代理继承） |
| `/etc/ssh/sshd_config.d/90-vps-init.conf` | SSH 服务端配置（PermitRootLogin、UseDNS） |
| `/etc/apt/apt.conf.d/90-proxy.conf` | APT 代理（Family 环境） |
| `/etc/fail2ban/jail.d/90-vps-sshd.local` | fail2ban SSH 防护（banaction=ufw、ignoreip） |
| `/etc/fail2ban/fail2ban.d/90-vps-ipv6.local` | fail2ban IPv6 支持（allowipv6=auto） |
| `/etc/systemd/journald.conf.d/90-vps-journal.conf` | Journal 日志上限与保留期（SystemMaxUse、MaxRetentionSec） |


### 隐私与安全

- 公共库中的 `vps_init.sh` 使用占位符，不含真实个人信息
- `vps_config.sh`、`vps_deploy.sh` 含真实值，已加入 `.gitignore`，请勿上传公共库
- fail2ban 复用 `TRUSTED_IPS` 作为 `ignoreip`，避免误封受信 IP
- 菜单 2（Install Docker）通过 `curl | sh` 执行 `get.docker.com` 脚本，菜单 6（Setup environment）会克隆并执行 `sastation/environment-config` 的 `run.sh`；两者均以 root 身份运行外部代码，请确认来源可信后再执行
