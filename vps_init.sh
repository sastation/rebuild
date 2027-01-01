#!/bin/bash
set -euo pipefail

# ============================================================
# Fixed constants — do not contain personal data
# ============================================================
APT_PROXY_CONF="/etc/apt/apt.conf.d/90-proxy.conf"
SUDOERS_FILE="/etc/sudoers.d/90-user-env"

# 默认值（可被 profile 覆盖）
ADMIN_USER=""
SSH_PORT=""
TIMEZONE="Asia/Shanghai"
DOMAIN=""
PROXY_HTTP=""
# shellcheck disable=SC2034  # 保留以兼容现有 vps_config.sh 中的 profile 定义
AREA="VPS"
DNS_PRIMARY="1.1.1.1"
DNS_SECONDARY="8.8.4.4"
JOURNAL_MAX_SIZE="64M"
GIT_NAME=""
GIT_EMAIL=""
SSH_AUTHORIZED_KEYS=()
TRUSTED_IPS=()
F2B_MAXRETRY="5"
F2B_FINDTIME="10m"
F2B_BANTIME="1h"

# ============================================================
# Profiles — 真实值由 vps_generate.sh 注入到 vps_deploy.sh
# ============================================================
PROFILES=( __PROFILE_LIST__ )

profile_common() {
    # __COMMON_BODY__
    :
}

# __PROFILE_FUNCS__

# ============================================================
# Runtime variables (do not edit)
# ============================================================
ID="$(id -u)"
OSName="$(awk -F'"' '/^NAME=/ {print $2}' /etc/os-release | awk '{print $1}')"
OSVersion="$(awk -F'"' '/VERSION_ID=/ {print $2}' /etc/os-release)"
Separator="$(printf '%*s' 50 '' | tr ' ' '*')"
SELECTED_PROFILE=""
USER_HOME=""
CURRENT_USER="$(id -un)"

# ============================================================
# Functions
# ============================================================

ProfileExists() {
    # 判断 profile 是否在 PROFILES 列表中
    local name="$1" p
    for p in "${PROFILES[@]}"; do
        [[ "${p}" = "${name}" ]] && return 0
    done
    return 1
}

SelectProfile() {
    # 确定当前 profile：命令行参数优先，否则交互选择
    if [[ -z "${SELECTED_PROFILE}" ]]; then
        if [[ ${#PROFILES[@]} -eq 0 ]]; then
            echo "ERROR: No profiles defined."
            echo "       Generate vps_deploy.sh via ./vps_generate.sh first."
            exit 1
        fi
        echo "=> Select profile"
        local i=1 name
        for name in "${PROFILES[@]}"; do
            echo "  ${i}) ${name}"
            i=$((i + 1))
        done
        local choice
        read -rp "Enter number or name [1]: " choice
        choice="${choice:-1}"
        if [[ "${choice}" =~ ^[0-9]+$ ]]; then
            SELECTED_PROFILE="${PROFILES[$((choice - 1))]:-}"
        else
            SELECTED_PROFILE="${choice}"
        fi
    fi

    if ! ProfileExists "${SELECTED_PROFILE}"; then
        echo "ERROR: profile '${SELECTED_PROFILE}' not found."
        echo "       Available: ${PROFILES[*]}"
        exit 1
    fi

    echo "Selected profile: ${SELECTED_PROFILE}"

    # 加载顺序：common 先，profile 后覆盖
    profile_common
    "profile_${SELECTED_PROFILE}"

    # 校验必要配置
    if [[ -z "${ADMIN_USER}" || "${ADMIN_USER}" == __* ]]; then
        echo "ERROR: ADMIN_USER is not set in profile '${SELECTED_PROFILE}'."
        exit 1
    fi

    # 派生运行时变量
    USER_HOME="/home/${ADMIN_USER}"

    # 代理与 APT 代理配置（PROXY_HTTP 有值则生效）
    if [[ -n "${PROXY_HTTP}" ]]; then
        export http_proxy="${PROXY_HTTP}"
        export https_proxy="${PROXY_HTTP}"
        if [[ "${ID}" -eq 0 ]]; then
            echo "Acquire::http::Proxy \"${PROXY_HTTP}\";" > "${APT_PROXY_CONF}"
            echo "Acquire::https::Proxy \"${PROXY_HTTP}\";" >> "${APT_PROXY_CONF}"
        fi
    fi
}

Root() {
    # 判断当前用户是否为 root
    if [[ "${ID}" -ne 0 ]]; then
        echo "Please run script as root!"
        exit 1
    fi
}

OS() {
    # 判断当前OS是否为 Ubuntu 或 Debian（不限制版本）
    if [[ "${OSName}" = "Ubuntu" ]] || [[ "${OSName}" = "Debian" ]]; then
        return 0
    else
        echo "OS is not Ubuntu or Debian..."
        exit 2
    fi
}

Hostname() {
    # 修改服务器名称（校验格式 + 幂等更新 /etc/hosts）
    echo "=> Change hostname"
    printf "Please input new hostname: "
    read -r opt

    if [[ -z "${opt}" ]] || (( ${#opt} > 64 )) || \
        ! [[ "${opt}" =~ ^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$ ]]; then
        echo "ERROR: Invalid hostname '${opt}' (RFC 1123, length <= 64)."
        return 1
    fi

    hostname "${opt}"
    printf '%s\n' "${opt}" > /etc/hostname
    hostnamectl set-hostname "${opt}"   # u18 or later command
    if grep -q '^127\.0\.1\.1' /etc/hosts 2>/dev/null; then
        sed -i "s/^127\.0\.1\.1.*/127.0.1.1\t${opt}/" /etc/hosts
    else
        printf '127.0.1.1\t%s\n' "${opt}" >> /etc/hosts
    fi
}

WriteSudoersLine() {
    # 安全追加 sudoers 行：经临时文件 + visudo -cf 校验后原子替换（幂等）
    local pattern="$1"
    local line="$2"
    if ! command -v visudo >/dev/null 2>&1; then
        echo "ERROR: visudo not found (install sudo first)."
        return 1
    fi
    if [[ -f "${SUDOERS_FILE}" ]] && grep -qE "${pattern}" "${SUDOERS_FILE}" 2>/dev/null; then
        echo "Sudoers rule already present (${pattern}), skipping."
        return 0
    fi
    local tmp
    tmp="$(mktemp)"
    if [[ -f "${SUDOERS_FILE}" ]]; then
        cp -a "${SUDOERS_FILE}" "${tmp}"
    fi
    printf '%s\n' "${line}" >> "${tmp}"
    chmod 0440 "${tmp}"
    if ! visudo -cf "${tmp}" >/dev/null; then
        echo "ERROR: visudo validation failed for '${line}', aborting without modifying ${SUDOERS_FILE}."
        rm -f "${tmp}"
        return 1
    fi
    mv -f "${tmp}" "${SUDOERS_FILE}"
}

User() {
    # 增加用户 ADMIN_USER，修改 root/ADMIN_USER 密码，修改 sudoers
    echo "=> Add user ${ADMIN_USER}, update root & ${ADMIN_USER} password"

    # 检查用户 ADMIN_USER 若没有则创建
    if id "${ADMIN_USER}" &>/dev/null; then
        echo "User ${ADMIN_USER} already exists. Skipping useradd."
    else
        useradd -m -s /bin/bash "${ADMIN_USER}"
    fi

    while true; do
        read -r -s -p "Input new password: " newP && echo
        if [[ -z "${newP}" ]]; then
            echo "Password cannot be empty!"
            continue
        fi
        read -r -s -p "Input password again: " secondP && echo

        if [[ "${newP}" != "${secondP}" ]]; then
            echo "Not match!"
        else
            break
        fi
    done

    echo "root:${newP}" | chpasswd
    echo "${ADMIN_USER}:${newP}" | chpasswd

    # Add into sudoers
    echo "=> Add ${ADMIN_USER} into sudoers (${SUDOERS_FILE})"
    apt update 2>/dev/null || true
    apt install sudo -y
    WriteSudoersLine "^${ADMIN_USER}[[:space:]]" "${ADMIN_USER}   ALL=(ALL:ALL) NOPASSWD:ALL" || return 1

    # 复制初始化脚本到 ADMIN_USER 目录
    cp /root/*.sh "${USER_HOME}/" 2>/dev/null || echo "No .sh files in /root to copy"
    chown "${ADMIN_USER}":"${ADMIN_USER}" "${USER_HOME}"/*.sh 2>/dev/null || true
    chmod 755 "${USER_HOME}"/*.sh 2>/dev/null || true

    # 写入 SSH 公钥到 root（幂等）
    if [[ ${#SSH_AUTHORIZED_KEYS[@]} -gt 0 ]]; then
        mkdir -p /root/.ssh
        chmod 700 /root/.ssh
        for key in "${SSH_AUTHORIZED_KEYS[@]}"; do
            grep -qF "${key}" /root/.ssh/authorized_keys 2>/dev/null && continue
            echo "${key}" >> /root/.ssh/authorized_keys
        done
    fi
}

SSH() {
    # 修改 sshd 配置（通过 drop-in 文件）
    echo "=> Setup ssh server"
    read -rsp $'Press enter to continue...\n'

    local sshd_config="/etc/ssh/sshd_config"
    local dropin_dir="/etc/ssh/sshd_config.d"
    local dropin_file="${dropin_dir}/90-vps-init.conf"
    local zrebuild_dropin="${dropin_dir}/99-zrebuild.conf"

    mkdir -p "${dropin_dir}"

    # 备份原配置以便 sshd -t 校验失败时回滚
    local had_dropin=false bak_dropin="" bak_sshd="" had_zrebuild=false bak_zrebuild=""
    if [[ -f "${dropin_file}" ]]; then
        had_dropin=true
        bak_dropin="$(mktemp)"
        cp -a "${dropin_file}" "${bak_dropin}"
    fi
    bak_sshd="$(mktemp)"
    cp -a "${sshd_config}" "${bak_sshd}"
    if [[ -f "${zrebuild_dropin}" ]]; then
        had_zrebuild=true
        bak_zrebuild="$(mktemp)"
        cp -a "${zrebuild_dropin}" "${bak_zrebuild}"
    fi

    echo "=> Write ${dropin_file}"
    # 写入 drop-in 配置
    {
        echo "# Managed by vps_init.sh"
        echo "PermitRootLogin prohibit-password"
        echo "UseDNS no"
        echo "#GatewayPorts yes"
    } > "${dropin_file}"

    # 修改 sshd 的监听端口（先校验端口合法性，并注释旧 Port 避免双端口累加）
    if [[ -n "${SSH_PORT}" ]]; then
        if [[ "${SSH_PORT}" =~ ^[0-9]+$ ]] && (( 10#${SSH_PORT} >= 1 && 10#${SSH_PORT} <= 65535 )); then
            read -rp "=> Setup ssh server => Change port to ${SSH_PORT}? === (y/No) " opt
            case "${opt}" in
                y|yes)
                    sed -i 's/^Port /#Port /' "${sshd_config}"
                    if [[ -f "${zrebuild_dropin}" ]]; then
                        sed -i 's/^Port /#Port /' "${zrebuild_dropin}"
                    fi
                    echo "Port ${SSH_PORT}" >> "${dropin_file}"
                    ;;
            esac
        else
            echo "WARNING: Invalid SSH_PORT '${SSH_PORT}', skipping port change."
        fi
    fi

    # 确保 sshd_config 包含 Include 指令（插入顶部保证 drop-in 优先于主配置）
    if ! grep -qF "Include ${dropin_dir}/*.conf" "${sshd_config}" 2>/dev/null; then
        local tmp_sshd
        tmp_sshd="$(mktemp)"
        {
            echo "Include ${dropin_dir}/*.conf"
            echo ""
            cat "${sshd_config}"
        } > "${tmp_sshd}"
        cat "${tmp_sshd}" > "${sshd_config}"
        rm -f "${tmp_sshd}"
    fi

    # 重启前强制 sshd -t 校验，失败自动回滚不重启
    mkdir -p /run/sshd
    chmod 0755 /run/sshd
    if ! sshd -t; then
        echo "ERROR: sshd configuration test failed! Rolling back changes."
        if ${had_dropin}; then
            cp -a "${bak_dropin}" "${dropin_file}"
        else
            rm -f "${dropin_file}"
        fi
        cp -a "${bak_sshd}" "${sshd_config}"
        if ${had_zrebuild}; then
            cp -a "${bak_zrebuild}" "${zrebuild_dropin}"
        fi
        rm -f "${bak_dropin}" "${bak_sshd}" "${bak_zrebuild}"
        return 1
    fi
    rm -f "${bak_dropin}" "${bak_sshd}" "${bak_zrebuild}"

    # 兼容原生 Ubuntu 24.04/26.04 的 ssh.socket 激活模式，切回 ssh.service 确保自定义端口生效
    if systemctl is-enabled ssh.socket &>/dev/null || systemctl is-active ssh.socket &>/dev/null; then
        systemctl disable --now ssh.socket
        systemctl enable ssh.service
    fi

    systemctl restart ssh 2>/dev/null || systemctl restart sshd 2>/dev/null || service ssh restart
}

Update() {
    # 更新系统及安装必要的应用（非交互，不装推荐依赖，保留 net-tools）
    echo "=> Update system & install necessary packages"
    DEBIAN_FRONTEND=noninteractive apt-get update
    DEBIAN_FRONTEND=noninteractive apt-get upgrade -y

    local -a pkgs=(
        # 基础系统与权限
        sudo ca-certificates cron systemd-timesyncd iputils-ping
        # 网络与排障
        wget curl traceroute nmap whois mtr-tiny dnsutils net-tools lsof
        # 终端、编辑器与效率工具
        git tmux screen zsh vim htop rsync psmisc tree bc jq mosh file unzip
    )
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${pkgs[@]}"

    timedatectl set-ntp true
    systemctl restart systemd-timesyncd
}

Enable_RC_Local() {
    # 开启 rc.local 服务
    # 现代 Debian/Ubuntu 的 rc-local.service 为 static 单元（无 [Install] 段），
    # 只要 /etc/rc.local 具备可执行权限，systemd-rc-local-generator 会在开机时
    # 自动将其挂载到 multi-user.target，无需也不能执行 systemctl enable rc-local。
    if [[ -f /etc/rc.local ]]; then
        echo "/etc/rc.local already exists, skipping."
        return
    fi
    cat > /etc/rc.local << 'EOF'
#!/bin/bash
sleep 1
EOF
    chmod +x /etc/rc.local
    systemctl daemon-reload
    systemctl start rc-local
}

Disable_Resolve() {
    # 关闭 systemd-resolved 服务，创建 /etc/resolv.conf，使用静态 DNS
    if [[ ! -f /etc/resolv.conf-bak ]]; then
        mv /etc/resolv.conf /etc/resolv.conf-bak
    fi
    resolv_file="/etc/resolv.conf"
    {
        if [[ -n "${DOMAIN}" ]]; then
            echo "#domain ${DOMAIN}"
            echo "search ${DOMAIN}"
        fi
        echo "nameserver ${DNS_PRIMARY}"
        [[ -n "${DNS_SECONDARY}" ]] && echo "nameserver ${DNS_SECONDARY}"
    } > "${resolv_file}"

    if systemctl status systemd-resolved-varlink.socket &> /dev/null; then
        systemctl disable --now systemd-resolved-varlink.socket
    fi
    
    if systemctl status systemd-resolved-monitor.socket &> /dev/null; then
        systemctl disable --now systemd-resolved-monitor.socket
    fi 
    
    if systemctl status systemd-resolved.service &> /dev/null; then
        systemctl disable --now systemd-resolved.service
    fi
}

Set_Journal() {
    # 通过 drop-in 设置日志上限与保留期（幂等，不修改主配置文件）
    local dropin_dir="/etc/systemd/journald.conf.d"
    local dropin_file="${dropin_dir}/90-vps-journal.conf"
    mkdir -p "${dropin_dir}"
    cat > "${dropin_file}" << EOF
[Journal]
SystemMaxUse=${JOURNAL_MAX_SIZE}
MaxRetentionSec=7d
EOF
    systemctl restart systemd-journald

    journalctl --disk-usage
}

Modify_Sudoers() {
    # 在 sudoers.d 中添加选项：继承代理环境、设置超时时间（幂等 + visudo 校验）
    WriteSudoersLine "Defaults timestamp_timeout=30" "Defaults timestamp_timeout=30" || return 1
    WriteSudoersLine "Defaults env_keep=" 'Defaults env_keep="http_proxy https_proxy HTTP_PROXY HTTPS_PROXY"' || return 1
    chmod 0440 "${SUDOERS_FILE}"
    echo "=> Updated ${SUDOERS_FILE}"
}

Set_Ping() {
    # ubuntu/debian set ping permission
    setcap cap_net_raw+ep /bin/ping 2>/dev/null || true
}

UFW() {
    # 配置防火墙
    echo "=> Setup firewall"
    apt -y install ufw
    ufw allow 22/tcp
    [[ -n "${SSH_PORT}" ]] && ufw allow "${SSH_PORT}/tcp"
    ufw allow 80
    ufw allow 443
    ufw allow 2443
    ufw allow 8443
    ufw allow 60001:60005/udp
    ufw allow from 172.17.0.1/24 to 172.17.0.1/24

    echo "Y" | ufw enable
}

TZ() {
    # 更改时区
    echo "=> Change timezone to ${TIMEZONE}"
    timedatectl set-timezone "${TIMEZONE}"
}

BBR() {
    # 安装及配置 BBR（通过 sysctl.d drop-in，幂等）
    echo "=> Enable BBR"
    cat > /etc/sysctl.d/90-vps-bbr.conf << 'EOF'
# --- 核心网络配置 (旁路由必需) ---
#net.ipv4.ip_forward=1
#net.ipv4.conf.all.send_redirects=0
#net.ipv4.conf.default.send_redirects=0
#net.ipv4.conf.all.accept_redirects=0
#net.ipv4.conf.default.accept_redirects=0

# --- Docker 与高并发相关 ---
net.ipv4.tcp_tw_reuse=1
net.ipv4.tcp_fin_timeout=30
net.core.somaxconn=32768
net.core.netdev_max_backlog=5000
fs.file-max=65536

# --- 网络性能调优 ---
vm.swappiness=10
net.core.rmem_max=16777216
net.core.wmem_max=16777216
net.core.default_qdisc=fq
net.ipv4.tcp_congestion_control=bbr

# --- 禁用 IPv6 ---
#net.ipv6.conf.all.disable_ipv6=1
#net.ipv6.conf.default.disable_ipv6=1
EOF

    # conntrack 参数（仅模块可用时追加）
    if modprobe -n nf_conntrack 2>/dev/null; then
        modprobe nf_conntrack 2>/dev/null || true
        cat >> /etc/sysctl.d/90-vps-bbr.conf << 'EOF'
# --- 设置连接参数 ---
# 小内存主机设置最大连接数限制 = nf_conntrack_buckets * 4
#net.netfilter.nf_conntrack_buckets = 4096
#net.netfilter.nf_conntrack_max = 16384

# 缩短 TIME_WAIT 和 ESTABLISHED 的超时时间
net.netfilter.nf_conntrack_tcp_timeout_established = 1200
net.netfilter.nf_conntrack_tcp_timeout_syn_sent=30
net.netfilter.nf_conntrack_tcp_timeout_time_wait = 30
net.netfilter.nf_conntrack_tcp_timeout_close_wait = 15
net.netfilter.nf_conntrack_tcp_timeout_fin_wait = 30
EOF
    fi

    if ! sysctl -p /etc/sysctl.d/90-vps-bbr.conf; then
        echo "WARNING: Some sysctl parameters failed to apply (check kernel support for BBR/nf_conntrack); continuing."
    fi
}

Docker_Proxy() {
    # 设置 Docker 服务使用代理
    mkdir -p /etc/systemd/system/docker.service.d
    cat > /etc/systemd/system/docker.service.d/http-proxy.conf << EOF
[Service]
Environment="HTTP_PROXY=${PROXY_HTTP}"
Environment="HTTPS_PROXY=${PROXY_HTTP}"
Environment="NO_PROXY=localhost,127.0.0.0/8,*.lan"
EOF
    systemctl daemon-reload
    systemctl show --property Environment docker
    systemctl restart docker
}

Docker() {
    # 安装 Docker
    echo "=> Install docker"
    read -rsp $'Press enter to continue...\n'

    curl -sSL https://get.docker.com/ | sh
    usermod -aG docker "${ADMIN_USER}"

    if [[ -n "${PROXY_HTTP}" ]]; then
        read -rp "=> Setup Docker => Set proxies? === (y/No) " opt
        case "${opt}" in
            y|yes) Docker_Proxy ;;
        esac
    fi

    # docker pull linuxserver/smokeping || true
    # docker pull ubuntu || true
    docker pull alpine || true
}

SetupUserEnv() {
    # 对当前用户环境进行配置（root 运行时配置 root，用户运行时配置该用户）
    echo "=> Setup ${CURRENT_USER} env"

    read -rp "=> Setup git global? === (y/No) " opt
    if [[ "${opt}" = "y" ]] || [[ "${opt}" = "yes" ]]; then
        git config --global user.email "${GIT_EMAIL}"
        git config --global user.name "${GIT_NAME}"
        git config --global core.editor "vim"
        git config --global core.pager 'less -F -X'
        git config --global push.default matching
    fi

    read -rp "=> Setup .ssh/authorized_keys? === (y/No) " opt
    if [[ "${opt}" = "y" ]] || [[ "${opt}" = "yes" ]]; then
        mkdir -p "${HOME}/.ssh"
        chmod 700 "${HOME}/.ssh"
        for key in "${SSH_AUTHORIZED_KEYS[@]}"; do
            grep -qF "${key}" "${HOME}/.ssh/authorized_keys" 2>/dev/null && continue
            echo "${key}" >> "${HOME}/.ssh/authorized_keys"
        done
    fi

    echo "=> Setup env"
    read -rsp $'Press enter to continue...\n'
    cd ~
    mkdir -p coding/github
    cd coding/github
    if [[ -d environment-config ]]; then
        echo "environment-config already exists, skipping clone."
    else
        git clone --depth=1 https://github.com/sastation/environment-config.git
    fi
    cd environment-config
    ./run.sh
}

Verify() {
    # 基本信息
    echo "UID: ${ID}"
    echo "OSName: ${OSName}"
    echo "OSVersion: ${OSVersion}"
    
    # 验证配置
    echo "======"
    sudo sysctl net.ipv4.tcp_available_congestion_control
    sudo lsmod | grep bbr || true
    echo "======"
    sudo ss -lntp
    sudo ss -lnup
    echo "======"
    if [ -x /usr/sbin/ufw ]; then
        echo "UFW Status:"
        sudo ufw status
    fi
}

F2B() {
    # 防暴力破解登录：fail2ban 保护 SSH，通过 UFW 执行封禁
    echo "=> Setup fail2ban (SSH brute-force protection)"
    if ! command -v ufw >/dev/null 2>&1 || ! ufw status 2>/dev/null | grep -q '^Status: active'; then
        echo "ERROR: UFW is not installed or not active. Please run UFW setup first (banaction = ufw)."
        return 1
    fi
    apt -y install fail2ban

    local jail_dir="/etc/fail2ban/jail.d"
    local jail_file="${jail_dir}/90-vps-sshd.local"
    local f2b_dir="/etc/fail2ban/fail2ban.d"
    local ipv6_file="${f2b_dir}/90-vps-ipv6.local"

    # 优先读取 sshd 实际监听端口，兜底使用 SSH_PORT
    local detected_ports ssh_port
    detected_ports="$(sshd -T 2>/dev/null | awk '/^port / {print $2}' | sort -nu | paste -sd, - || true)"
    ssh_port="${detected_ports:-${SSH_PORT:-22}}"

    # 组装 ignoreip：本地 + 受信 IP
    local ignore="127.0.0.1/8 ::1"
    if [[ ${#TRUSTED_IPS[@]} -gt 0 ]]; then
        ignore="${ignore} ${TRUSTED_IPS[*]}"
    fi

    # allowipv6 属于 fail2ban.d 的 [Definition] 段，而非 jail.d
    mkdir -p "${f2b_dir}"
    cat > "${ipv6_file}" << 'EOF'
[Definition]
allowipv6 = auto
EOF

    mkdir -p "${jail_dir}"
    # 覆盖式写入，保证幂等
    cat > "${jail_file}" << EOF
[DEFAULT]
backend  = systemd
banaction = ufw
ignoreip = ${ignore}

[sshd]
enabled  = true
port     = ${ssh_port}
maxretry = ${F2B_MAXRETRY}
findtime = ${F2B_FINDTIME}
bantime  = ${F2B_BANTIME}
EOF

    systemctl enable --now fail2ban
    systemctl reload fail2ban 2>/dev/null || systemctl restart fail2ban
    echo "=> fail2ban configured (${jail_file}, port=${ssh_port})"
    fail2ban-client status sshd 2>/dev/null || true
}



# ============================================================
# Main
# ============================================================
MAX=30

# 解析命令行参数：--profile <name> / -p <name>
while [[ $# -gt 0 ]]; do
    case "$1" in
        --profile|-p)
            SELECTED_PROFILE="${2:-}"
            shift 2
            ;;
        --profile=*)
            SELECTED_PROFILE="${1#*=}"
            shift
            ;;
        *)
            shift
            ;;
    esac
done

SelectProfile

while [[ "${MAX}" -gt 0 ]]; do
    echo "${Separator}"
    echo "*** Root Permission ***"
    echo "* 1. First-time system setup"
    echo "* 2. Install Docker"
    echo "* 3. Change hostname"
    echo "* 4. Adjust system services"
    echo "* 5. Setup fail2ban"
    echo ""
    echo "*** Local Permission"
    echo "* 6. Setup environment of ${CURRENT_USER}"
    echo "* 7. Verify ENV"
    echo ""
    echo "* Q: Quit"
    echo "${Separator}"

    printf "Choice: "
    read -r opt

    case "${opt}" in
    1)
        Root
        OS

        read -rp "=== Run User? === (y/No) " opt
        case "${opt}" in y|yes) User ;; esac

        read -rp "=== Run SSH? === (y/No) " opt
        case "${opt}" in y|yes) SSH ;; esac

        read -rp "=== Run Update? === (y/No) " opt
        case "${opt}" in y|yes) Update ;; esac

        read -rp "=== Run UFW? === (y/No) " opt
        case "${opt}" in y|yes) UFW ;; esac

        read -rp "=== Run TZ? === (y/No) " opt
        case "${opt}" in y|yes) TZ ;; esac

        read -rp "=== Run BBR? === (y/No) " opt
        case "${opt}" in y|yes) BBR ;; esac

        read -rp "=== Run fail2ban? === (y/No) " opt
        case "${opt}" in y|yes) F2B ;; esac
        ;;
    2)
        Root
        OS
        Docker
        ;;
    3)
        Root
        OS
        Hostname
        ;;
    4)
        Root
        OS
        read -rp "=== Enable rc.local? === (y/No) " opt
        case "${opt}" in y|yes) Enable_RC_Local ;; esac

        read -rp "=== Disable systemd-resolve? === (y/No) " opt
        case "${opt}" in y|yes) Disable_Resolve ;; esac

        read -rp "=== Set Journal? === (y/No) " opt
        case "${opt}" in y|yes) Set_Journal ;; esac

        read -rp "=== Change sudoers options? === (y/No) " opt
        case "${opt}" in y|yes) Modify_Sudoers ;; esac

        read -rp "=== Set ping permission? === (y/No) " opt
        case "${opt}" in y|yes) Set_Ping ;; esac
        ;;
    5)
        Root
        OS
        F2B
        ;;
    6)
        SetupUserEnv
        ;;
    7)
        Verify
        ;;
    Q|q)
        break
        ;;
    *)
        printf 'The param [%s] is not valid, try again.\n' "${opt}"
        ;;
    esac

    MAX=$((MAX - 1))
done

exit 0

# Google Authenticator 安装配置移至独立脚本 vps_auth.sh
# 启用/修改 netplan 见脚本 vps_netplan.sh
