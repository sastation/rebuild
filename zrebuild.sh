#!/usr/bin/env bash
# zrebuild.sh — 单文件自包含 Debian / Ubuntu 一键重装脚本
#
# 路线：Alpine RAMFS + 官方 Cloud Image（qcow2 文件复制部署）
# 架构：x86_64 (amd64) / aarch64 (arm64) | 固件：UEFI / Legacy BIOS (GRUB2)
# 特性：
#   - 无参交互向导 + 有参非交互直跑
#   - PTUUID 唯一锁定主盘，防止多盘/重启盘符漂移误删
#   - 一次性引导（UEFI BootNext / BIOS custom.cfg + grub-reboot）与 reset 可逆撤销
#   - 全链路 HTTP 代理透传（--proxy，仅装机期生效，不污染新系统）
#   - Debian / Ubuntu 统一启用 netplan + systemd-networkd + dhcp-identifier: mac
#   - Debian 统一使用标准架构内核（linux-image-<arch>）
#   - SSH drop-in 写入 99-zrebuild.conf，避免遮挡后续 vps_init.sh 的 90-vps-init.conf

set -euo pipefail

# ============================================================
# 常量与默认值
# ============================================================
readonly SCRIPT_NAME="zrebuild.sh"
readonly BOOT_MARK_BEGIN="### BEGIN zrebuild ###"
readonly BOOT_MARK_END="### END zrebuild ###"
readonly EFI_LABEL="zrebuild"
readonly EFI_DIR_NAME="reinstall"
readonly BIOS_ENTRY_NAME="zrebuild"
readonly DEFAULT_CN_MIRROR="mirror.nju.edu.cn"
readonly MIN_RAM_MB=512
readonly MIN_RAM_KB=480000
readonly WORK_DIR_BASE="/tmp/zrebuild"

DISTRO=""
VERSION_INPUT=""
RELEASEVER=""
CODENAME=""
IMG_URL=""
CUSTOM_IMG_URL=""
MIRROR=""
APT_MIRROR_INPUT=""
APT_MIRROR=""
PROXY=""
SWAP_MB="256"
USERNAME="root"
PASSWORD=""
PASSWORD_GENERATED=false
SSH_KEY_INPUT=""
SSH_KEYS_CONTENT=""
SSH_PORT="22"
HOSTNAME_VAL=""
DNS_INPUT=""
HOST_DNS=""
MINIMAL=0
HOLD=0
ACTION=""

IS_IN_CHINA=false
BASEARCH=""
DEB_ARCH=""
IS_VIRT=false
IS_EFI=false
MAIN_DISK_NAME=""
MAIN_DISK_ID=""
ALPINE_VER=""
ALPINE_VMLINUZ=""
ALPINE_INITRD=""
ALPINE_MODLOOP=""
ALPINE_REPO=""
ALPINE_BOOT_MIRROR=""
FEDORA_GRUB_EFI_URL=""
FEDORA_GRUB_EFI_FILE=""
DEB_MIRROR=""
CONSOLE_ARGS=""
WORK_DIR=""
EFI_MOUNT=""
BIOS_GRUB_DIR=""
BIOS_CUSTOM_CFG=""
GRUB_CMD="grub"
NET_RECORDS=()

# 颜色输出
readonly C_BLUE='\033[36m'
readonly C_YELLOW='\033[33m'
readonly C_RED='\033[31m'
readonly C_GREEN='\033[32m'
readonly C_RESET='\033[0m'

info() { printf '%b[INFO]%b %s\n' "${C_BLUE}" "${C_RESET}" "$*"; }
ok()   { printf '%b[ OK ]%b %s\n' "${C_GREEN}" "${C_RESET}" "$*"; }
warn() { printf '%b[WARN]%b %s\n' "${C_YELLOW}" "${C_RESET}" "$*" >&2; }
die()  { printf '%b[ERROR]%b %s\n' "${C_RED}" "${C_RESET}" "$*" >&2; exit 1; }

cleanup_workdir() {
    if [[ -n "${WORK_DIR}" && -d "${WORK_DIR}" ]]; then
        rm -rf "${WORK_DIR}"
    fi
}

usage() {
    cat <<EOF
用法：
  bash ${SCRIPT_NAME}                                    无参数进入交互向导
  bash ${SCRIPT_NAME} debian [12|13|版本号|代号] [选项]
  bash ${SCRIPT_NAME} ubuntu [24.04|26.04|版本号|代号] [--minimal] [选项]
  bash ${SCRIPT_NAME} reset                              撤销待重启的重装引导与临时文件
  bash ${SCRIPT_NAME} -h | --help                        显示帮助

选项：
  --username <name>      目标系统用户名（默认: root）
  --password <pass>      登录密码（未指定 --ssh-key 时生效；默认随机生成 16 位强密码）
  --ssh-key <key>        SSH 公钥（支持公钥串 / 本地文件 / github:<user> / http(s) URL）
                         指定后禁用密码登录
  --ssh-port <port>      SSH 监听端口，1..65535（默认: 22）
  --hostname <host>      主机名（RFC 1123，长度 <= 64）
  --dns <servers>        自定义 DNS（逗号或空格分隔的 IPv4/IPv6 地址）
  --mirror <host>        装机期镜像站主机名（控制 Alpine/Cloud Image，不含协议和路径）
  --apt-mirror <src>     新系统 APT 源简写（aliyun|tencent|tuna|tsinghua|ustc|bfsu|nju|official）
                         或镜像站主机名（默认保留官方源；国内无指定时装机期临时加速后还原）
  --swap <MB>            新系统 /swapfile 大小，单位 MB，填 0 不创建（默认: 256）
  --proxy <url>          HTTP/HTTPS 代理地址（如 http://proxy.lan:8080，仅装机期生效）
  --img <url>            自定义 Debian/Ubuntu qcow2/img 直链兜底
  --minimal              仅 Ubuntu 生效，使用 minimal 云镜像
  --hold <1|2>           1: 仅进 Alpine 应急 SSH 不动盘；2: 装完保留 /os 不自动重启
EOF
}

# ============================================================
# 工具与校验函数
# ============================================================
is_valid_ipv4() {
    local ip="$1"
    [[ "${ip}" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || return 1
    local IFS='.'
    local -a octets=()
    read -r -a octets <<< "${ip}"
    local o
    for o in "${octets[@]}"; do
        [[ "${o}" =~ ^[0-9]+$ ]] && (( 10#${o} >= 0 && 10#${o} <= 255 )) || return 1
    done
    return 0
}

is_valid_ipv6() {
    local ip="$1"
    [[ "${ip}" == *:* ]] || return 1
    [[ "${ip}" =~ ^[0-9a-fA-F:]+$ ]] || return 1
    # 拒绝超过一个 ::
    local stripped="${ip//::/}"
    local count=$(( (${#ip} - ${#stripped}) / 2 ))
    (( count <= 1 )) || return 1
    return 0
}

is_valid_ip() {
    is_valid_ipv4 "$1" || is_valid_ipv6 "$1"
}

validate_username() {
    [[ "$1" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]] || die "非法用户名: '$1'（仅允许小写字母、数字、下划线、连字符，且以字母或下划线开头，长度 <= 32）"
}

validate_port() {
    if ! [[ "$1" =~ ^[0-9]+$ ]] || (( 10#$1 < 1 || 10#$1 > 65535 )); then
        die "非法 SSH 端口: '$1'（需为 1..65535 的整数）"
    fi
}

validate_hostname() {
    local h="$1"
    [[ -z "${h}" ]] && return 0
    (( ${#h} <= 64 )) || die "非法主机名: '$h'（总长度不得超过 64）"
    [[ "${h}" =~ ^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$ ]] \
        || die "非法主机名: '$h'（不符合 RFC 1123）"
}

validate_dns() {
    [[ -z "$1" ]] && return 0
    local normalized="${1//,/ }"
    local -a items=()
    local -a clean=()
    read -r -a items <<< "${normalized}"
    local item
    for item in "${items[@]}"; do
        [[ -z "${item}" ]] && continue
        is_valid_ip "${item}" || die "非法 DNS 地址: '${item}'"
        clean+=("${item}")
    done
    DNS_INPUT="${clean[*]}"
}

validate_mirror() {
    [[ -z "$1" ]] && return 0
    local m="$1"
    [[ "${m}" != *"://"* && "${m}" != *"/"* && "${m}" != *" "* ]] \
        || die "非法镜像站主机名: '${m}'（仅填写主机名，不含协议或路径，例如 mirrors.sjtug.sjtu.edu.cn）"
    [[ "${m}" =~ ^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$ ]] \
        || die "非法镜像站主机名: '${m}'"
}

resolve_and_validate_apt_mirror() {
    local raw="$1"
    if [[ -z "${raw}" ]]; then
        APT_MIRROR=""
        return 0
    fi
    local lc="${raw,,}"
    case "${lc}" in
        aliyun)        APT_MIRROR="mirrors.aliyun.com" ;;
        tencent)       APT_MIRROR="mirrors.cloud.tencent.com" ;;
        tuna|tsinghua) APT_MIRROR="mirrors.tuna.tsinghua.edu.cn" ;;
        ustc)          APT_MIRROR="mirrors.ustc.edu.cn" ;;
        bfsu)          APT_MIRROR="mirrors.bfsu.edu.cn" ;;
        nju)           APT_MIRROR="mirror.nju.edu.cn" ;;
        official)      APT_MIRROR="" ;;
        *)
            validate_mirror "${raw}"
            APT_MIRROR="${raw}"
            ;;
    esac
}

validate_swap() {
    if ! [[ "$1" =~ ^[0-9]+$ ]] || (( 10#$1 > 65536 )); then
        die "非法 --swap 大小: '$1'（需为 0..65536 的整数 MB，0 表示不创建）"
    fi
}

validate_proxy() {
    [[ -z "$1" ]] && return 0
    [[ "$1" =~ ^https?://[^[:space:]/]+(:[0-9]{1,5})?(/.*)?$ ]] \
        || die "非法代理 URL: '$1'（格式应为 http://host:port 或 https://host:port）"
}

validate_hold() {
    [[ "$1" == "0" || "$1" == "1" || "$1" == "2" ]] || die "非法 --hold 参数: '$1'（仅支持 1 或 2）"
}

validate_img_url() {
    [[ -z "$1" ]] && return 0
    [[ "$1" =~ ^https?://[^[:space:]]+$ ]] || die "非法镜像 URL: '$1'"
}

apply_proxy_env() {
    if [[ -n "${PROXY}" ]]; then
        export http_proxy="${PROXY}"
        export https_proxy="${PROXY}"
        export HTTP_PROXY="${PROXY}"
        export HTTPS_PROXY="${PROXY}"
        export no_proxy="localhost,127.0.0.1,::1"
        export NO_PROXY="localhost,127.0.0.1,::1"
    fi
}

shell_quote() {
    local s="$1"
    printf "'%s'" "${s//\'/\'\"\'\"\'}"
}

curl_probe() {
    local url="$1"
    local ua="${2:-}"
    local -a args=(-fsSL -r 0-0 --connect-timeout 15 --max-time 30 -o /dev/null)
    if [[ -n "${ua}" ]]; then
        args+=(-A "${ua}")
    fi
    curl "${args[@]}" "${url}" >/dev/null 2>&1
}

install_host_pkg() {
    local pkg="$1"
    if command -v apt-get >/dev/null 2>&1; then
        DEBIAN_FRONTEND=noninteractive apt-get update -qq >/dev/null 2>&1 || true
        DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "${pkg}" >/dev/null 2>&1
    elif command -v dnf >/dev/null 2>&1; then
        dnf install -y -q "${pkg}" >/dev/null 2>&1
    elif command -v yum >/dev/null 2>&1; then
        yum install -y -q "${pkg}" >/dev/null 2>&1
    elif command -v apk >/dev/null 2>&1; then
        apk add --no-cache -q "${pkg}" >/dev/null 2>&1
    else
        return 1
    fi
}

ensure_host_cmd() {
    local cmd="$1"
    local pkg="${2:-$1}"
    if ! command -v "${cmd}" >/dev/null 2>&1; then
        info "正在安装宿主依赖工具: ${pkg}"
        install_host_pkg "${pkg}" || die "缺少命令 '${cmd}' 且自动安装 '${pkg}' 失败，请先手动安装。"
        command -v "${cmd}" >/dev/null 2>&1 || die "安装 '${pkg}' 后仍找不到命令 '${cmd}'。"
    fi
}

hash_password_sha512() {
    local pass="$1"
    local hashed=""
    if command -v openssl >/dev/null 2>&1; then
        hashed="$(printf '%s' "${pass}" | openssl passwd -6 -stdin 2>/dev/null || true)"
    fi
    if [[ -z "${hashed}" ]] && command -v mkpasswd >/dev/null 2>&1; then
        hashed="$(printf '%s' "${pass}" | mkpasswd -m sha-512 --stdin 2>/dev/null || true)"
    fi
    if [[ -z "${hashed}" ]] && command -v python3 >/dev/null 2>&1; then
        hashed="$(PW="${pass}" python3 -c 'import crypt, os; print(crypt.crypt(os.environ["PW"], crypt.mksalt(crypt.METHOD_SHA512)))' 2>/dev/null || true)"
    fi
    if [[ -z "${hashed}" ]] && command -v perl >/dev/null 2>&1; then
        hashed="$(PW="${pass}" perl -e 'use Digest::SHA; my @c=("a".."z","A".."Z","0".."9",".","/"); my $s=""; $s.=$c[int(rand(@c))] for 1..16; print crypt($ENV{PW}, "\$6\$".$s."\$"), "\n";' 2>/dev/null || true)"
    fi
    [[ "${hashed}" == \$6\$* ]] || die "无法生成 SHA-512 密码哈希（请安装 openssl 或 whois/mkpasswd）。"
    printf '%s\n' "${hashed}"
}

generate_random_password() {
    local pass=""
    pass="$(tr -dc 'A-Za-z0-9._!@#%^*+-' </dev/urandom | head -c 16 || true)"
    (( ${#pass} == 16 )) || die "生成随机密码失败。"
    printf '%s' "${pass}"
}

resolve_ssh_keys() {
    local src="$1"
    [[ -z "${src}" ]] && return 0

    local raw=""
    if [[ "${src}" =~ ^github:([a-zA-Z0-9-]+)$ ]]; then
        local gh_user="${BASH_REMATCH[1]}"
        info "正在从 GitHub 获取 SSH 公钥: ${gh_user}"
        raw="$(curl -fsSL --connect-timeout 10 --max-time 20 "https://github.com/${gh_user}.keys")" \
            || die "从 GitHub 获取公钥失败: https://github.com/${gh_user}.keys"
    elif [[ "${src}" =~ ^https?:// ]]; then
        info "正在下载 SSH 公钥: ${src}"
        raw="$(curl -fsSL --connect-timeout 10 --max-time 20 "${src}")" \
            || die "下载 SSH 公钥失败: ${src}"
    elif [[ -f "${src}" && -r "${src}" ]]; then
        raw="$(cat "${src}")"
    else
        raw="${src}"
    fi

    local valid=""
    local line
    while IFS= read -r line || [[ -n "${line}" ]]; do
        line="${line%$'\r'}"
        [[ -z "${line}" || "${line}" == \#* ]] && continue
        if [[ "${line}" =~ ^(ssh-(rsa|ed25519|dss)|ecdsa-sha2-nistp(256|384|521)|sk-(ssh-ed25519|ecdsa-sha2-nistp256)@openssh\.com)[[:space:]]+[A-Za-z0-9+/=]+ ]]; then
            valid+="${line}"$'\n'
        fi
    done <<< "${raw}"

    [[ -n "${valid}" ]] || die "未解析到有效的 SSH 公钥（来源: ${src}）"
    SSH_KEYS_CONTENT="${valid}"
}

# ============================================================
# CLI 解析与交互向导
# ============================================================
require_opt_val() {
    local opt="$1"
    local argc_left="$2"
    (( argc_left >= 2 )) || die "选项 ${opt} 缺少参数值。"
}

parse_args() {
    if [[ $# -eq 0 ]]; then
        ACTION="wizard"
        return 0
    fi

    case "$1" in
        -h|--help)
            usage
            exit 0
            ;;
        reset)
            shift
            (( $# == 0 )) || die "reset 子命令不接受额外参数。"
            ACTION="reset"
            return 0
            ;;
        debian|ubuntu)
            ACTION="install"
            DISTRO="$1"
            shift
            ;;
        *)
            die "未知命令或参数: '$1'（运行 '${SCRIPT_NAME} --help' 查看用法）"
            ;;
    esac

    # 可选的版本号或代号位置参数
    if [[ $# -gt 0 && "$1" != -* ]]; then
        VERSION_INPUT="$1"
        shift
    fi

    while [[ $# -gt 0 ]]; do
        case "$1" in
            --username)
                require_opt_val "$1" "$#"
                USERNAME="$2"
                shift 2
                ;;
            --username=*)
                USERNAME="${1#*=}"
                shift
                ;;
            --password)
                require_opt_val "$1" "$#"
                PASSWORD="$2"
                shift 2
                ;;
            --password=*)
                PASSWORD="${1#*=}"
                shift
                ;;
            --ssh-key)
                require_opt_val "$1" "$#"
                SSH_KEY_INPUT="$2"
                shift 2
                ;;
            --ssh-key=*)
                SSH_KEY_INPUT="${1#*=}"
                shift
                ;;
            --ssh-port)
                require_opt_val "$1" "$#"
                SSH_PORT="$2"
                shift 2
                ;;
            --ssh-port=*)
                SSH_PORT="${1#*=}"
                shift
                ;;
            --hostname)
                require_opt_val "$1" "$#"
                HOSTNAME_VAL="$2"
                shift 2
                ;;
            --hostname=*)
                HOSTNAME_VAL="${1#*=}"
                shift
                ;;
            --dns)
                require_opt_val "$1" "$#"
                DNS_INPUT="$2"
                shift 2
                ;;
            --dns=*)
                DNS_INPUT="${1#*=}"
                shift
                ;;
            --mirror)
                require_opt_val "$1" "$#"
                MIRROR="$2"
                shift 2
                ;;
            --mirror=*)
                MIRROR="${1#*=}"
                shift
                ;;
            --apt-mirror)
                require_opt_val "$1" "$#"
                APT_MIRROR_INPUT="$2"
                shift 2
                ;;
            --apt-mirror=*)
                APT_MIRROR_INPUT="${1#*=}"
                shift
                ;;
            --swap)
                require_opt_val "$1" "$#"
                SWAP_MB="$2"
                shift 2
                ;;
            --swap=*)
                SWAP_MB="${1#*=}"
                shift
                ;;
            --proxy)
                require_opt_val "$1" "$#"
                PROXY="$2"
                shift 2
                ;;
            --proxy=*)
                PROXY="${1#*=}"
                shift
                ;;
            --img)
                require_opt_val "$1" "$#"
                CUSTOM_IMG_URL="$2"
                shift 2
                ;;
            --img=*)
                CUSTOM_IMG_URL="${1#*=}"
                shift
                ;;
            --minimal)
                MINIMAL=1
                shift
                ;;
            --hold)
                require_opt_val "$1" "$#"
                HOLD="$2"
                shift 2
                ;;
            --hold=*)
                HOLD="${1#*=}"
                shift
                ;;
            -h|--help)
                usage
                exit 0
                ;;
            *)
                die "未知选项: '$1'（运行 '${SCRIPT_NAME} --help' 查看用法）"
                ;;
        esac
    done
}

interactive_wizard() {
    echo "================================================================"
    echo "  zrebuild.sh — Debian / Ubuntu 一键重装向导"
    echo "  路线：Alpine RAMFS + 官方 Cloud Image（统一启用 netplan）"
    echo "================================================================"
    echo ""
    echo "请选择操作："
    echo "  1) 安装 Debian（默认 13 trixie）"
    echo "  2) 安装 Ubuntu（默认 24.04 noble）"
    echo "  3) reset（撤销待重启的重装引导与临时文件）"
    local choice
    read -r -p "请输入选项 [1]: " choice
    choice="${choice:-1}"

    case "${choice}" in
        1)
            ACTION="install"
            DISTRO="debian"
            echo ""
            echo "选择 Debian 版本："
            echo "  1) Debian 13 (trixie)"
            echo "  2) Debian 12 (bookworm)"
            echo "  或直接输入版本号 / 代号（如 14、forky）"
            local dver
            read -r -p "请选择 [1]: " dver
            case "${dver:-1}" in
                1) VERSION_INPUT="13" ;;
                2) VERSION_INPUT="12" ;;
                *) VERSION_INPUT="${dver}" ;;
            esac
            ;;
        2)
            ACTION="install"
            DISTRO="ubuntu"
            echo ""
            echo "选择 Ubuntu 版本："
            echo "  1) Ubuntu 24.04 (noble)"
            echo "  2) Ubuntu 26.04 (resolute)"
            echo "  或直接输入版本号 / 代号（如 28.04）"
            local uver
            read -r -p "请选择 [1]: " uver
            case "${uver:-1}" in
                1) VERSION_INPUT="24.04" ;;
                2) VERSION_INPUT="26.04" ;;
                *) VERSION_INPUT="${uver}" ;;
            esac
            local min_ans
            read -r -p "是否使用 Ubuntu minimal 镜像? [y/N]: " min_ans
            case "${min_ans}" in
                y|Y|yes|YES) MINIMAL=1 ;;
                *) MINIMAL=0 ;;
            esac
            ;;
        3)
            ACTION="reset"
            return 0
            ;;
        *)
            die "无效选项: '${choice}'"
            ;;
    esac

    local cur_host=""
    cur_host="$(hostname 2>/dev/null || true)"
    echo ""
    read -r -p "主机名（直接回车使用 '${cur_host:-$DISTRO}'）: " HOSTNAME_VAL
    HOSTNAME_VAL="${HOSTNAME_VAL:-${cur_host:-$DISTRO}}"

    read -r -p "用户名 [root]: " USERNAME
    USERNAME="${USERNAME:-root}"

    echo ""
    read -r -p "SSH 公钥（公钥串 / 文件路径 / github:<user> / URL；留空则使用密码）: " SSH_KEY_INPUT
    if [[ -z "${SSH_KEY_INPUT}" ]]; then
        read -r -s -p "登录密码（直接回车自动生成 16 位强密码）: " PASSWORD
        echo ""
    fi

    read -r -p "SSH 端口 [22]: " SSH_PORT
    SSH_PORT="${SSH_PORT:-22}"

    echo ""
    read -r -p "HTTP/HTTPS 代理（如 http://proxy.lan:8080，留空不使用，仅装机期生效）: " PROXY
    read -r -p "装机期镜像站主机名（留空自动判断）: " MIRROR
    read -r -p "新系统 APT 源（aliyun/tencent/tuna/ustc/bfsu/nju 或主机名，留空保留官方源）: " APT_MIRROR_INPUT
    read -r -p "新系统 Swapfile 大小 MB（填 0 不创建）[256]: " SWAP_MB
    SWAP_MB="${SWAP_MB:-256}"
    read -r -p "自定义 DNS（逗号或空格分隔，留空自动）: " DNS_INPUT

    local min_tag=""
    if [[ "${MINIMAL}" -eq 1 ]]; then
        min_tag=" (minimal)"
    fi
    local swap_desc="禁用"
    if [[ "${SWAP_MB}" =~ ^[0-9]+$ ]] && (( 10#${SWAP_MB} > 0 )); then
        swap_desc="${SWAP_MB} MB (/swapfile)"
    fi
    echo ""
    echo "----------------------- 配置摘要 -----------------------"
    echo "  目标系统   : ${DISTRO} ${VERSION_INPUT}${min_tag}"
    echo "  主机名     : ${HOSTNAME_VAL}"
    echo "  用户名     : ${USERNAME}"
    if [[ -n "${SSH_KEY_INPUT}" ]]; then
        echo "  登录方式   : SSH 公钥（禁用密码登录）"
    elif [[ -n "${PASSWORD}" ]]; then
        echo "  登录方式   : 自定义密码"
    else
        echo "  登录方式   : 自动生成 16 位随机强密码"
    fi
    echo "  SSH 端口   : ${SSH_PORT}"
    echo "  代理地址   : ${PROXY:-无}"
    echo "  装机镜像站 : ${MIRROR:-自动}"
    echo "  新系统 APT : ${APT_MIRROR_INPUT:-官方默认源}"
    echo "  Swapfile   : ${swap_desc}"
    echo "  自定义 DNS : ${DNS_INPUT:-自动}"
    echo "--------------------------------------------------------"
    warn "重装过程会在重启进入 Alpine 后清空系统盘！"
    local confirm
    read -r -p "确认继续准备重装引导? [y/N]: " confirm
    case "${confirm}" in
        y|Y|yes|YES) ;;
        *)
            info "已取消操作。"
            exit 0
            ;;
    esac
}

validate_args() {
    validate_username "${USERNAME}"
    validate_port "${SSH_PORT}"
    validate_hostname "${HOSTNAME_VAL}"
    validate_dns "${DNS_INPUT}"
    validate_mirror "${MIRROR}"
    resolve_and_validate_apt_mirror "${APT_MIRROR_INPUT}"
    validate_swap "${SWAP_MB}"
    validate_proxy "${PROXY}"
    validate_hold "${HOLD}"
    validate_img_url "${CUSTOM_IMG_URL}"
    if [[ "${MINIMAL}" -eq 1 && "${DISTRO}" != "ubuntu" ]]; then
        warn "--minimal 仅对 Ubuntu 生效，已忽略。"
        MINIMAL=0
    fi
    if [[ -n "${SSH_KEY_INPUT}" && -n "${PASSWORD}" ]]; then
        warn "已同时指定 --ssh-key 与 --password，将启用纯公钥登录并忽略密码。"
        PASSWORD=""
    fi
}

# ============================================================
# 宿主环境检查与指纹采集
# ============================================================
check_host_env() {
    [[ "${EUID}" -eq 0 ]] || die "请以 root 权限运行本脚本。"

    if [[ "${ACTION}" == "reset" ]]; then
        return 0
    fi

    # 排除容器
    if command -v systemd-detect-virt >/dev/null 2>&1 && systemd-detect-virt -qc >/dev/null 2>&1; then
        die "检测到当前运行在容器环境中，不支持重装。"
    fi
    if [[ -e /proc/vz && ! -e /proc/bc ]]; then
        die "检测到 OpenVZ 容器环境，不支持重装。"
    fi
    if [[ -r /proc/1/environ ]] && tr '\0' '\n' </proc/1/environ | grep -qx 'container=lxc'; then
        die "检测到 LXC 容器环境，不支持重装。"
    fi

    # 架构校验
    BASEARCH="$(uname -m)"
    case "${BASEARCH}" in
        x86_64)  DEB_ARCH="amd64" ;;
        aarch64) DEB_ARCH="arm64" ;;
        *) die "不支持的 CPU 架构: ${BASEARCH}（仅支持 x86_64 与 aarch64）" ;;
    esac

    # UEFI & Secure Boot 检查
    if [[ -d /sys/firmware/efi ]]; then
        IS_EFI=true
        local sb_var
        sb_var="$(find /sys/firmware/efi/efivars -maxdepth 1 -name 'SecureBoot-*' 2>/dev/null | head -n 1 || true)"
        if [[ -n "${sb_var}" ]]; then
            local sb_val
            sb_val="$(od -An -t u1 "${sb_var}" 2>/dev/null | awk '{print $NF}' || true)"
            if [[ "${sb_val}" == "1" ]]; then
                die "检测到 UEFI Secure Boot 已开启，请先在固件中关闭 Secure Boot 再执行重装。"
            fi
        fi
    else
        IS_EFI=false
    fi

    # 内存检查（>= 512MB 名义内存）
    local mem_kb mem_mb
    mem_kb="$(awk '/^MemTotal:/ {print $2}' /proc/meminfo)"
    [[ "${mem_kb}" =~ ^[0-9]+$ ]] || die "无法读取系统内存大小。"
    mem_mb=$(( mem_kb / 1024 + 64 ))
    if (( mem_kb < MIN_RAM_KB && mem_mb < MIN_RAM_MB )); then
        die "可用内存不足（当前 MemTotal: $((mem_kb / 1024)) MB），要求 >= ${MIN_RAM_MB} MB。"
    fi

    # 虚拟化探测（用于 Alpine 内核风味与 Ubuntu 内核风味）
    if command -v systemd-detect-virt >/dev/null 2>&1; then
        if systemd-detect-virt -qv >/dev/null 2>&1; then
            IS_VIRT=true
        else
            IS_VIRT=false
        fi
    else
        local dmi=""
        dmi="$(cat /sys/class/dmi/id/sys_vendor /sys/class/dmi/id/product_name 2>/dev/null || true)"
        if grep -Eqi 'qemu|kvm|vmware|virtualbox|xen|microsoft|amazon|google|digitalocean|openstack|bochs|bhyve' <<< "${dmi}"; then
            IS_VIRT=true
        else
            IS_VIRT=false
        fi
    fi

    # 宿主必要工具
    ensure_host_cmd curl curl
    ensure_host_cmd gzip gzip
    ensure_host_cmd cpio cpio
    ensure_host_cmd fdisk fdisk
    ensure_host_cmd lsblk util-linux
    ensure_host_cmd findmnt util-linux
    ensure_host_cmd ip iproute2
    if ${IS_EFI}; then
        ensure_host_cmd efibootmgr efibootmgr
    fi
}

collect_main_disk() {
    local root_src
    root_src="$(findmnt -no SOURCE / | head -n 1 || true)"
    # 去除 btrfs 子卷后缀，例如 /dev/sda2[/@]
    root_src="${root_src%%\[*}"
    [[ "${root_src}" == /dev/* ]] || die "无法识别根分区块设备: '${root_src}'"

    local disks
    disks="$(lsblk -nsro NAME,TYPE "${root_src}" 2>/dev/null \
        | awk '$2 == "disk" && $1 !~ /^(loop|sr|nbd|ram|zram)/ {print $1}' \
        | sort -u || true)"

    local disk_count
    disk_count="$(grep -c . <<< "${disks}" || true)"
    (( disk_count == 1 )) || die "主盘识别不唯一（检测到 ${disk_count} 块: ${disks:-无}），暂不支持跨盘根分区。"

    MAIN_DISK_NAME="${disks}"
    local raw_id
    raw_id="$(fdisk -l "/dev/${MAIN_DISK_NAME}" 2>/dev/null \
        | awk -F': ' '/Disk identifier/ {print $2; exit}' \
        | awk '{print $1}' \
        | sed 's/^0[xX]//' \
        | tr '[:upper:]' '[:lower:]' || true)"

    if [[ ! "${raw_id}" =~ ^[0-9a-f]{8}$ && ! "${raw_id}" =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]]; then
        die "主盘 /dev/${MAIN_DISK_NAME} 的 PTUUID 格式无效: '${raw_id}'"
    fi
    MAIN_DISK_ID="${raw_id}"
    info "主盘指纹: /dev/${MAIN_DISK_NAME} (PTUUID=${MAIN_DISK_ID})"
}

collect_netconf() {
    local -a ifaces=()
    local iface
    while IFS= read -r iface; do
        [[ -z "${iface}" ]] && continue
        case "${iface}" in
            lo|docker*|veth*|br-*|virbr*|tun*|tap*|wg*|warp*) continue ;;
        esac
        local exists=false existing
        for existing in "${ifaces[@]+"${ifaces[@]}"}"; do
            [[ "${existing}" == "${iface}" ]] && exists=true && break
        done
        ${exists} || ifaces+=("${iface}")
    done < <(
        {
            ip -4 route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev") print $(i+1)}'
            ip -6 route show default 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev") print $(i+1)}'
        }
    )

    (( ${#ifaces[@]} > 0 )) || die "未检测到默认路由网卡，无法采集网络指纹。"

    NET_RECORDS=()
    local eth mac v4_line v4_addr v4_route_line v4_gw v4_mode
    local all_v6_lines v6_line v6_addr v6_route_line v6_gw v6_mode route_src cand cand_addr mtu
    for eth in "${ifaces[@]}"; do
        [[ -r "/sys/class/net/${eth}/address" ]] || continue
        mac="$(tr '[:upper:]' '[:lower:]' <"/sys/class/net/${eth}/address")"
        [[ -n "${mac}" && "${mac}" != "00:00:00:00:00:00" ]] || continue

        v4_mode="none"
        v4_line="$(ip -4 -o addr show scope global dev "${eth}" 2>/dev/null | head -n 1 || true)"
        v4_addr="$(awk '{print $4; exit}' <<< "${v4_line}" || true)"
        v4_route_line="$(ip -4 route show default dev "${eth}" 2>/dev/null | head -n 1 || true)"
        v4_gw="$(awk '{for(i=1;i<=NF;i++) if($i=="via") {print $(i+1); exit}}' <<< "${v4_route_line}" || true)"
        if [[ -z "${v4_gw}" || -z "${v4_addr}" ]]; then
            v4_addr=""
            v4_gw=""
        else
            if grep -qE '(^|[[:space:]])dynamic([[:space:]]|$)' <<< "${v4_line}" \
                || grep -qE '(^|[[:space:]])proto[[:space:]]+dhcp([[:space:]]|$)' <<< "${v4_route_line}"; then
                v4_mode="dhcp"
            else
                v4_mode="static"
            fi
        fi

        v6_mode="none"
        all_v6_lines="$(ip -6 -o addr show scope global dev "${eth}" 2>/dev/null | grep -v 'temporary' || true)"
        v6_line="$(head -n 1 <<< "${all_v6_lines}" || true)"
        v6_addr="$(awk '{print $4; exit}' <<< "${v6_line}" || true)"
        if [[ -n "${v6_addr}" ]]; then
            route_src="$(ip -6 route get 2001:4860:4860::8888 dev "${eth}" 2>/dev/null \
                | awk '{for(i=1;i<=NF;i++) if($i=="src") {print $(i+1); exit}}' || true)"
            if [[ -n "${route_src}" ]]; then
                while IFS= read -r cand; do
                    cand_addr="$(awk '{print $4; exit}' <<< "${cand}" || true)"
                    if [[ "${cand_addr%%/*}" == "${route_src}" ]]; then
                        v6_line="${cand}"
                        v6_addr="${cand_addr}"
                        break
                    fi
                done <<< "${all_v6_lines}"
            fi
        fi
        v6_route_line="$(ip -6 route show default dev "${eth}" 2>/dev/null | head -n 1 || true)"
        v6_gw="$(awk '{for(i=1;i<=NF;i++) if($i=="via") {print $(i+1); exit}}' <<< "${v6_route_line}" || true)"
        if [[ -z "${v6_gw}" || -z "${v6_addr}" ]]; then
            v6_addr=""
            v6_gw=""
        else
            if grep -qE '(^|[[:space:]])(dynamic|mngtmpaddr)([[:space:]]|$)' <<< "${v6_line}" \
                || grep -qE '(^|[[:space:]])proto[[:space:]]+(ra|dhcp)([[:space:]]|$)' <<< "${v6_route_line}"; then
                v6_mode="dhcp"
            else
                v6_mode="static"
            fi
        fi

        mtu=""
        if [[ -r "/sys/class/net/${eth}/mtu" ]]; then
            mtu="$(tr -d '[:space:]' <"/sys/class/net/${eth}/mtu")"
            if ! [[ "${mtu}" =~ ^[0-9]+$ ]] || (( mtu == 1500 || mtu < 576 || mtu > 9216 )); then
                mtu=""
            fi
        fi

        if [[ -n "${v4_addr}" || -n "${v6_addr}" ]]; then
            NET_RECORDS+=("${mac}|${v4_addr}|${v4_gw}|${v4_mode}|${v6_addr}|${v6_gw}|${v6_mode}|${mtu}")
            local v4_desc="无" v6_desc="无" mtu_desc=""
            [[ -n "${v4_addr}" ]] && v4_desc="${v4_addr}/${v4_gw} [${v4_mode}]"
            [[ -n "${v6_addr}" ]] && v6_desc="${v6_addr}/${v6_gw} [${v6_mode}]"
            [[ -n "${mtu}" ]] && mtu_desc=" mtu=${mtu}"
            info "采集网卡: ${eth} (${mac}) v4=${v4_desc} v6=${v6_desc}${mtu_desc}"
        fi
    done

    (( ${#NET_RECORDS[@]} > 0 )) || die "未能采集到任何有效的 IPv4/IPv6 网络配置。"

    # 采集原机非回环上游 DNS（供静态 IP 场景无 --dns 时继承）
    HOST_DNS=""
    local -a host_dns_arr=()
    local rf ns existing_ns dup
    for rf in /run/systemd/resolve/resolv.conf /etc/resolv.conf; do
        [[ -r "${rf}" ]] || continue
        while IFS= read -r ns; do
            ns="${ns%%\%*}"
            [[ -z "${ns}" ]] && continue
            case "${ns}" in
                127.*|0.0.0.0|::1|::) continue ;;
            esac
            is_valid_ip "${ns}" || continue
            dup=false
            for existing_ns in "${host_dns_arr[@]+"${host_dns_arr[@]}"}"; do
                [[ "${existing_ns}" == "${ns}" ]] && dup=true && break
            done
            if ! ${dup}; then
                host_dns_arr+=("${ns}")
                (( ${#host_dns_arr[@]} >= 4 )) && break 2
            fi
        done < <(awk '/^[[:space:]]*nameserver[[:space:]]+/ {print $2}' "${rf}" 2>/dev/null || true)
    done
    if (( ${#host_dns_arr[@]} > 0 )); then
        HOST_DNS="${host_dns_arr[*]}"
        info "采集原机 DNS: ${HOST_DNS}"
    fi
}

# ============================================================
# 区域检测、动态版本与镜像 URL 解析 + 预探测
# ============================================================
detect_region() {
    local host loc="" hit_host=""
    for host in www.qualcomm.cn www.visa.com.cn www.cloudflare.com; do
        loc="$(curl -fsSL --connect-timeout 5 --max-time 10 "https://${host}/cdn-cgi/trace" 2>/dev/null \
            | awk -F= '$1 == "loc" {gsub("\r", "", $2); print $2; exit}' || true)"
        if [[ "${loc}" =~ ^[A-Za-z]{2}$ ]]; then
            hit_host="${host}"
            break
        fi
        loc=""
    done

    if [[ -z "${loc}" ]]; then
        if [[ -n "${MIRROR}" ]]; then
            IS_IN_CHINA=false
            warn "区域探测端点（qualcomm.cn / visa.com.cn / cloudflare.com）均不可达，已按 --mirror ${MIRROR} 继续（IS_IN_CHINA=false）。"
            return 0
        fi
        die "无法探测网络区域（www.qualcomm.cn / www.visa.com.cn / www.cloudflare.com 均不可达），请检查网络连通性，或通过 --proxy / --mirror 指定通道。"
    fi

    if [[ "${loc^^}" == "CN" ]]; then
        IS_IN_CHINA=true
    else
        IS_IN_CHINA=false
    fi
    info "中国大陆网络检测: ${IS_IN_CHINA} (loc=${loc^^}, via ${hit_host})"
}

effective_mirror() {
    if [[ -n "${MIRROR}" ]]; then
        printf '%s' "${MIRROR}"
    elif ${IS_IN_CHINA}; then
        printf '%s' "${DEFAULT_CN_MIRROR}"
    else
        printf ''
    fi
}

try_alpine_base() {
    local base_url="$1"
    local flavour="$2"

    local yaml
    yaml="$(curl -fsSL -A Wget --connect-timeout 10 --max-time 20 \
        "${base_url}/latest-stable/releases/${BASEARCH}/latest-releases.yaml" 2>/dev/null || true)"
    [[ -n "${yaml}" ]] || return 1

    local full_ver
    full_ver="$(awk '/^[[:space:]]*version:[[:space:]]*/ {print $2; exit}' <<< "${yaml}" | tr -d '\r"')"
    [[ "${full_ver}" =~ ^([0-9]+\.[0-9]+)\.[0-9]+$ ]] || return 1
    local ver="${BASH_REMATCH[1]}"

    local boot_mirror="${base_url}/v${ver}"
    local vmlinuz="${boot_mirror}/releases/${BASEARCH}/netboot/vmlinuz-${flavour}"
    local initrd="${boot_mirror}/releases/${BASEARCH}/netboot/initramfs-${flavour}"
    local modloop="${boot_mirror}/releases/${BASEARCH}/netboot/modloop-${flavour}"
    local repo="${boot_mirror}/main"
    local comm="${boot_mirror}/community"

    curl_probe "${vmlinuz}" Wget || return 1
    curl_probe "${initrd}" Wget  || return 1
    curl_probe "${modloop}" Wget || return 1
    curl_probe "${repo}/${BASEARCH}/APKINDEX.tar.gz" Wget || return 1
    curl_probe "${comm}/${BASEARCH}/APKINDEX.tar.gz" Wget || return 1

    ALPINE_VER="${ver}"
    ALPINE_BOOT_MIRROR="${boot_mirror}"
    ALPINE_VMLINUZ="${vmlinuz}"
    ALPINE_INITRD="${initrd}"
    ALPINE_MODLOOP="${modloop}"
    ALPINE_REPO="${repo}"
    return 0
}

resolve_alpine() {
    local flavour
    ${IS_VIRT} && flavour="virt" || flavour="lts"

    local -a hosts=()
    if [[ -n "${MIRROR}" ]]; then
        hosts+=("${MIRROR}")
        if ${IS_IN_CHINA}; then
            if [[ "${MIRROR}" != "${DEFAULT_CN_MIRROR}" ]]; then
                hosts+=("${DEFAULT_CN_MIRROR}")
            fi
        else
            hosts+=("dl-cdn.alpinelinux.org")
        fi
    elif ${IS_IN_CHINA}; then
        hosts+=("${DEFAULT_CN_MIRROR}")
    else
        hosts+=("dl-cdn.alpinelinux.org")
    fi

    local -a tried_urls=()
    local host scheme base_url
    for host in "${hosts[@]}"; do
        for scheme in https http; do
            base_url="${scheme}://${host}/alpine"
            tried_urls+=("${base_url}")
            if [[ "${scheme}" == "http" ]]; then
                warn "HTTPS 访问 ${host} 失败，降级为 HTTP（无传输加密）: ${base_url}"
            fi
            if try_alpine_base "${base_url}" "${flavour}"; then
                if [[ -n "${MIRROR}" && "${host}" != "${MIRROR}" ]]; then
                    warn "镜像站 ${MIRROR} 的 Alpine 底座/APK 仓库不完整或被拦截，Alpine 临时底座已自动回退至 ${base_url}（目标 Cloud Image 与新系统 APT 源仍使用 ${MIRROR}）"
                fi
                info "Alpine 底座: v${ALPINE_VER} (${flavour}) -> ${ALPINE_BOOT_MIRROR}"
                return 0
            fi
        done
    done

    die "无法找到可用的 Alpine 底座镜像（已尝试: ${tried_urls[*]}）"
}

resolve_debian() {
    local m
    m="$(effective_mirror)"
    if [[ -n "${m}" ]]; then
        DEB_MIRROR="${m}/debian"
    else
        DEB_MIRROR="deb.debian.org/debian"
    fi

    local ver="${VERSION_INPUT:-13}"
    if [[ "${ver}" =~ ^[a-z]+$ ]]; then
        CODENAME="${ver}"
        case "${CODENAME}" in
            bookworm) RELEASEVER="12" ;;
            trixie)   RELEASEVER="13" ;;
            forky)    RELEASEVER="14" ;;
            duke)     RELEASEVER="15" ;;
            *)
                local rel_txt
                rel_txt="$(curl -fsSL --connect-timeout 10 --max-time 20 "https://${DEB_MIRROR}/dists/${CODENAME}/Release" 2>/dev/null || true)"
                RELEASEVER="$(awk -F': ' '/^Version:/ {print $2; exit}' <<< "${rel_txt}" | cut -d. -f1 | tr -d '\r ' || true)"
                [[ -n "${RELEASEVER}" ]] || die "无法通过代号 '${CODENAME}' 解析 Debian 版本号，请改用 --img 指定镜像。"
                ;;
        esac
    else
        RELEASEVER="${ver%%.*}"
        case "${RELEASEVER}" in
            12) CODENAME="bookworm" ;;
            13) CODENAME="trixie" ;;
            14) CODENAME="forky" ;;
            15) CODENAME="duke" ;;
            *)
                local rel_txt
                rel_txt="$(curl -fsSL --connect-timeout 10 --max-time 20 "https://${DEB_MIRROR}/dists/Debian${RELEASEVER}/Release" 2>/dev/null || true)"
                CODENAME="$(awk -F': ' '/^Codename:/ {print $2; exit}' <<< "${rel_txt}" | tr -d '\r ' || true)"
                [[ -n "${CODENAME}" ]] || die "无法解析 Debian ${RELEASEVER} 的代号，请传入代号或使用 --img 指定镜像。"
                ;;
        esac
    fi

    if [[ -n "${CUSTOM_IMG_URL}" ]]; then
        IMG_URL="${CUSTOM_IMG_URL}"
    else
        local cdimage_base
        if [[ -n "${m}" ]]; then
            cdimage_base="https://${m}/debian-cdimage"
        else
            cdimage_base="https://cdimage.debian.org/images"
        fi
        IMG_URL="${cdimage_base}/cloud/${CODENAME}/latest/debian-${RELEASEVER}-nocloud-${DEB_ARCH}.qcow2"
    fi

    info "目标系统: Debian ${RELEASEVER} (${CODENAME}) ${DEB_ARCH}"
    info "Cloud Image: ${IMG_URL}"
}

resolve_ubuntu() {
    local m
    m="$(effective_mirror)"
    if [[ -n "${m}" ]]; then
        if [[ "${DEB_ARCH}" == "arm64" ]]; then
            DEB_MIRROR="${m}/ubuntu-ports"
        else
            DEB_MIRROR="${m}/ubuntu"
        fi
    else
        if [[ "${DEB_ARCH}" == "arm64" ]]; then
            DEB_MIRROR="ports.ubuntu.com/ubuntu-ports"
        else
            DEB_MIRROR="archive.ubuntu.com/ubuntu"
        fi
    fi

    local ver="${VERSION_INPUT:-24.04}"
    if [[ "${ver}" =~ ^[a-z]+$ ]]; then
        CODENAME="${ver}"
        case "${CODENAME}" in
            noble)    RELEASEVER="24.04" ;;
            resolute) RELEASEVER="26.04" ;;
            *)
                local meta
                meta="$(curl -fsSL --connect-timeout 10 --max-time 20 "https://changelogs.ubuntu.com/meta-release" 2>/dev/null || true)"
                RELEASEVER="$(awk -v d="${CODENAME}" '
                    /^Dist:/ { cur=$2 }
                    /^Version:/ && cur==d { print $2; exit }
                ' <<< "${meta}" | awk '{print $1}' | tr -d '\r' || true)"
                [[ -n "${RELEASEVER}" ]] || die "无法通过代号 '${CODENAME}' 解析 Ubuntu 版本号，请改用 --img 指定镜像。"
                ;;
        esac
    else
        RELEASEVER="${ver}"
        case "${RELEASEVER}" in
            24.04) CODENAME="noble" ;;
            26.04) CODENAME="resolute" ;;
            *)
                local meta_url meta=""
                for meta_url in \
                    "https://changelogs.ubuntu.com/meta-release-lts" \
                    "https://changelogs.ubuntu.com/meta-release"; do
                    meta="$(curl -fsSL --connect-timeout 10 --max-time 20 "${meta_url}" 2>/dev/null || true)"
                    CODENAME="$(awk -v v="${RELEASEVER}" '
                        /^Dist:/ { cur=$2 }
                        /^Version:/ {
                            ver=$2
                            sub(/ LTS$/, "", ver)
                            if (ver == v) { print cur; exit }
                        }
                    ' <<< "${meta}" | tr -d '\r' || true)"
                    [[ -n "${CODENAME}" ]] && break
                done
                [[ -n "${CODENAME}" ]] || die "无法解析 Ubuntu ${RELEASEVER} 的代号，请传入代号或使用 --img 指定镜像。"
                ;;
        esac
    fi

    if [[ -n "${CUSTOM_IMG_URL}" ]]; then
        IMG_URL="${CUSTOM_IMG_URL}"
    else
        local ci_base
        if [[ -n "${m}" ]]; then
            ci_base="https://${m}/ubuntu-cloud-images"
        else
            ci_base="https://cloud-images.ubuntu.com"
        fi

        if [[ "${MINIMAL}" -eq 1 ]]; then
            IMG_URL="${ci_base}/minimal/releases/${CODENAME}/release/ubuntu-${RELEASEVER}-minimal-cloudimg-${DEB_ARCH}.img"
        else
            IMG_URL="${ci_base}/releases/${CODENAME}/release/ubuntu-${RELEASEVER}-server-cloudimg-${DEB_ARCH}.img"
        fi

        # 兼容部分国内镜像站的 <codename>/<YYYYMMDD>/ 旧目录结构
        if [[ -n "${MIRROR}" ]] && ! curl_probe "${IMG_URL}"; then
            local latest_dir alt_url=""
            latest_dir="$(curl -fsSL --connect-timeout 10 --max-time 20 "${ci_base}/${CODENAME}/" 2>/dev/null \
                | grep -oE '[0-9]{8}/' | sort -u | tail -n 1 || true)"
            if [[ -n "${latest_dir}" ]]; then
                if [[ "${MINIMAL}" -eq 1 ]]; then
                    alt_url="${ci_base}/${CODENAME}/${latest_dir}${CODENAME}-minimal-cloudimg-${DEB_ARCH}.img"
                else
                    alt_url="${ci_base}/${CODENAME}/${latest_dir}${CODENAME}-server-cloudimg-${DEB_ARCH}.img"
                fi
                if curl_probe "${alt_url}"; then
                    IMG_URL="${alt_url}"
                fi
            fi
        fi
    fi

    local min_tag=""
    if [[ "${MINIMAL}" -eq 1 ]]; then
        min_tag=" [minimal]"
    fi
    info "目标系统: Ubuntu ${RELEASEVER} (${CODENAME}) ${DEB_ARCH}${min_tag}"
    info "Cloud Image: ${IMG_URL}"
}

resolve_fedora_grub_efi() {
    ${IS_EFI} || return 0
    case "${BASEARCH}" in
        x86_64)  FEDORA_GRUB_EFI_FILE="grubx64.efi" ;;
        aarch64) FEDORA_GRUB_EFI_FILE="grubaa64.efi" ;;
    esac

    local -a bases=()
    if [[ -n "${MIRROR}" ]]; then
        bases+=("https://${MIRROR}/fedora")
        bases+=("https://${DEFAULT_CN_MIRROR}/fedora")
    elif ${IS_IN_CHINA}; then
        bases+=("https://${DEFAULT_CN_MIRROR}/fedora")
    else
        bases+=("https://d2lzkl7pfhq30w.cloudfront.net/pub/fedora/linux")
    fi

    local base rel url
    for base in "${bases[@]}"; do
        for rel in 43 42 41 40; do
            url="${base}/releases/${rel}/Everything/${BASEARCH}/os/EFI/BOOT/${FEDORA_GRUB_EFI_FILE}"
            if curl_probe "${url}"; then
                FEDORA_GRUB_EFI_URL="${url}"
                info "UEFI 临时引导 GRUB: ${FEDORA_GRUB_EFI_URL}"
                return 0
            fi
        done
    done

    die "无法从镜像站找到可用的 Fedora ${FEDORA_GRUB_EFI_FILE}（已尝试: ${bases[*]}）。"
}

probe_all_urls() {
    info "正在预探测所有关键资源可达性..."
    curl_probe "${ALPINE_VMLINUZ}" Wget || die "Alpine 内核不可达: ${ALPINE_VMLINUZ}"
    curl_probe "${ALPINE_INITRD}" Wget  || die "Alpine initrd 不可达: ${ALPINE_INITRD}"
    curl_probe "${ALPINE_MODLOOP}" Wget || die "Alpine modloop 不可达: ${ALPINE_MODLOOP}"
    curl_probe "${ALPINE_REPO}/${BASEARCH}/APKINDEX.tar.gz" Wget \
        || die "Alpine main APK 仓库不可达: ${ALPINE_REPO}/${BASEARCH}/APKINDEX.tar.gz"
    curl_probe "${ALPINE_BOOT_MIRROR}/community/${BASEARCH}/APKINDEX.tar.gz" Wget \
        || die "Alpine community APK 仓库不可达: ${ALPINE_BOOT_MIRROR}/community/${BASEARCH}/APKINDEX.tar.gz"
    curl_probe "${IMG_URL}" || die "目标 Cloud Image 不可达: ${IMG_URL}（请检查版本号、--mirror 或改用 --img）"
    ok "全部资源探测通过。"
}

detect_consoles() {
    local -a args=()
    local tty
    for tty in ttyS0 ttyAMA0 tty0; do
        if [[ -c "/dev/${tty}" ]] && stty -g -F "/dev/${tty}" >/dev/null 2>&1; then
            args+=("console=${tty}")
        fi
    done
    CONSOLE_ARGS="${args[*]}"
    if [[ -n "${CONSOLE_ARGS}" ]]; then
        info "探测到可用控制台: ${CONSOLE_ARGS}"
    fi
}

# ============================================================
# 引导位置识别与 reset 回滚
# ============================================================
find_efi_mount() {
    local candidate mp fstype
    for candidate in /boot/efi /efi /boot; do
        if mountpoint -q "${candidate}" 2>/dev/null; then
            fstype="$(findmnt -no FSTYPE -T "${candidate}" 2>/dev/null | head -n 1 || true)"
            if [[ "${fstype}" == "vfat" ]]; then
                EFI_MOUNT="${candidate}"
                return 0
            fi
        fi
    done
    while read -r mp fstype; do
        if [[ "${fstype}" == "vfat" ]]; then
            EFI_MOUNT="${mp}"
            return 0
        fi
    done < <(findmnt -rn -o TARGET,FSTYPE 2>/dev/null || true)
    return 1
}

detect_bios_grub() {
    if command -v grub2-mkconfig >/dev/null 2>&1; then
        GRUB_CMD="grub2"
    elif command -v grub-mkconfig >/dev/null 2>&1; then
        GRUB_CMD="grub"
    else
        die "BIOS 模式下未找到 grub-mkconfig / grub2-mkconfig。"
    fi

    local grub_cfg=""
    if command -v update-grub >/dev/null 2>&1; then
        grub_cfg="$(grep -o '[^[:space:]]*grub\.cfg' "$(command -v update-grub)" 2>/dev/null | head -n 1 || true)"
    fi
    if [[ -z "${grub_cfg}" || ! -f "${grub_cfg}" ]]; then
        local c
        for c in /boot/grub/grub.cfg /boot/grub2/grub.cfg; do
            if [[ -f "${c}" ]]; then
                grub_cfg="${c}"
                break
            fi
        done
    fi
    [[ -n "${grub_cfg}" && -f "${grub_cfg}" ]] || die "BIOS 模式下未找到本地 grub.cfg。"

    BIOS_GRUB_DIR="$(dirname "${grub_cfg}")"
    BIOS_CUSTOM_CFG="${BIOS_GRUB_DIR}/custom.cfg"
}

remove_bios_mark_block() {
    local cfg="$1"
    [[ -f "${cfg}" ]] || return 0
    local tmp_cfg
    tmp_cfg="$(mktemp)"
    awk -v begin="${BOOT_MARK_BEGIN}" -v end="${BOOT_MARK_END}" '
        $0 == begin { skip=1; next }
        $0 == end   { skip=0; next }
        !skip       { print }
    ' "${cfg}" > "${tmp_cfg}" && cat "${tmp_cfg}" > "${cfg}"
    rm -f "${tmp_cfg}"
}

do_reset() {
    info "正在清理重装引导与临时文件..."
    rm -f /reinstall-vmlinuz /reinstall-initrd
    rm -rf "${WORK_DIR_BASE}".*

    if [[ -d /sys/firmware/efi ]]; then
        if find_efi_mount; then
            rm -rf "${EFI_MOUNT}/EFI/${EFI_DIR_NAME}"
            info "已清理 EFI 目录: ${EFI_MOUNT}/EFI/${EFI_DIR_NAME}"
        fi
        if command -v efibootmgr >/dev/null 2>&1; then
            if efibootmgr 2>/dev/null | grep -q 'BootNext:'; then
                efibootmgr --quiet --delete-bootnext 2>/dev/null || true
            fi
            local idx
            while IFS= read -r idx; do
                if [[ -n "${idx}" ]]; then
                    efibootmgr --quiet --bootnum "${idx}" --delete-bootnum 2>/dev/null || true
                fi
            done < <(
                efibootmgr 2>/dev/null \
                    | grep -E '^Boot[0-9a-fA-F]{4}' \
                    | grep -Ei "(${EFI_LABEL}|reinstall-lite)" \
                    | awk '{print $1}' | sed -e 's/^Boot//' -e 's/\*$//' || true
            )
            info "已清理相关 UEFI NVRAM 条目与 BootNext。"
        fi
    else
        local d cfg editenv_cmd=""
        for d in /boot/grub /boot/grub2; do
            cfg="${d}/custom.cfg"
            if [[ -f "${cfg}" ]] && grep -qF "${BOOT_MARK_BEGIN}" "${cfg}"; then
                remove_bios_mark_block "${cfg}"
                info "已清除 ${cfg} 中的 zrebuild 菜单块。"
            fi
        done
        if command -v grub2-editenv >/dev/null 2>&1; then
            editenv_cmd="grub2-editenv"
        elif command -v grub-editenv >/dev/null 2>&1; then
            editenv_cmd="grub-editenv"
        fi
        if [[ -n "${editenv_cmd}" ]]; then
            "${editenv_cmd}" - unset next_entry 2>/dev/null || true
            info "已清除 GRUB next_entry。"
        fi
    fi
    ok "reset 清理完成。"
}

# ============================================================
# 内嵌脚本输出与 initrd 定制
# ============================================================
emit_net_init_script() {
    local dst="$1"
    cat <<'__NET_INIT_EOF__' > "${dst}"
#!/bin/ash
# shellcheck shell=dash
# Alpine initramfs 阶段网络初始化脚本（按 MAC 匹配，DHCP/SLAAC 优先，静态/onlink 回退）

set -u

ENV_FILE="/configs/env.conf"
NET_FILE="/configs/net.conf"
TEST_TIMEOUT=5

is_in_china="false"
dns=""
host_dns=""
proxy=""

if [ -f "${ENV_FILE}" ]; then
    # 只提取需要的变量，避免覆盖 initramfs 自身环境变量
    _v=$(sed -n "s/^is_in_china='\(.*\)'$/\1/p" "${ENV_FILE}" | head -n 1)
    [ -n "${_v}" ] && is_in_china="${_v}"
    _v=$(sed -n "s/^dns='\(.*\)'$/\1/p" "${ENV_FILE}" | head -n 1)
    [ -n "${_v}" ] && dns="${_v}"
    _v=$(sed -n "s/^host_dns='\(.*\)'$/\1/p" "${ENV_FILE}" | head -n 1)
    [ -n "${_v}" ] && host_dns="${_v}"
    _v=$(sed -n "s/^proxy='\(.*\)'$/\1/p" "${ENV_FILE}" | head -n 1)
    [ -n "${_v}" ] && proxy="${_v}"
    unset _v
fi

if [ "${is_in_china}" = "true" ]; then
    DEF_V4_DNS1="223.5.5.5"
    DEF_V4_DNS2="119.29.29.29"
    DEF_V6_DNS1="2400:3200::1"
    DEF_V6_DNS2="2402:4e00::"
else
    DEF_V4_DNS1="1.1.1.1"
    DEF_V4_DNS2="8.8.8.8"
    DEF_V6_DNS1="2606:4700:4700::1111"
    DEF_V6_DNS2="2001:4860:4860::8888"
fi

log() {
    _eth="${ethx:-init}"
    _up=$(cut -d' ' -f1 /proc/uptime 2>/dev/null || echo "0")
    _msg="[${_up}] [${_eth}] $*"
    echo "${_msg}" >&2
    if [ -n "${ethx:-}" ]; then
        mkdir -p "/dev/netconf/${ethx}"
        echo "${_msg}" >> "/dev/netconf/${ethx}/logs"
    fi
}

find_eth_by_mac() {
    _mac="$1"
    # 过滤带 master 的从属虚拟网卡（如 Azure VF）
    ip -o link 2>/dev/null | grep -i "${_mac}" | grep -v ' master ' | awk '{print $2}' | cut -d: -f1 | cut -d@ -f1 | head -n 1
}

wait_for_eth() {
    _mac="$1"
    _i=0
    while [ "${_i}" -lt 30 ]; do
        _found=$(find_eth_by_mac "${_mac}")
        if [ -n "${_found}" ]; then
            echo "${_found}"
            return 0
        fi
        sleep 1
        _i=$((_i + 1))
    done
    return 1
}

probe_tcp() {
    _host="$1"
    _port="$2"
    if command -v nc >/dev/null 2>&1; then
        nc -z -w "${TEST_TIMEOUT}" "${_host}" "${_port}" </dev/null >/dev/null 2>&1
        return $?
    fi
    return 1
}

parse_proxy_host_port() {
    _url="$1"
    _hp=$(printf '%s' "${_url}" | sed -e 's|^https\?://||' -e 's|/.*$||' -e 's|^.*@||')
    case "${_hp}" in
        \[*\]:*)
            PROXY_HOST=$(printf '%s' "${_hp}" | sed -e 's|^\[\([^]]*\)\]:.*$|\1|')
            PROXY_PORT=$(printf '%s' "${_hp}" | sed -e 's|^.*:\([0-9]*\)$|\1|')
            ;;
        \[*\])
            PROXY_HOST=$(printf '%s' "${_hp}" | sed -e 's|^\[\([^]]*\)\]$|\1|')
            PROXY_PORT="80"
            ;;
        *:*)
            PROXY_HOST=$(printf '%s' "${_hp}" | cut -d: -f1)
            PROXY_PORT=$(printf '%s' "${_hp}" | cut -d: -f2)
            ;;
        *)
            PROXY_HOST="${_hp}"
            PROXY_PORT="80"
            ;;
    esac
}

test_v4_conn() {
    if [ -n "${proxy}" ]; then
        parse_proxy_host_port "${proxy}"
        case "${PROXY_HOST}" in
            *:*) ;; # 代理是 IPv6 字面量，跳过 v4 直测代理
            *)
                probe_tcp "${PROXY_HOST}" "${PROXY_PORT}" && return 0
                ;;
        esac
    fi
    probe_tcp "${DEF_V4_DNS1}" 443 && return 0
    probe_tcp "${DEF_V4_DNS1}" 53 && return 0
    probe_tcp "${DEF_V4_DNS1}" 80 && return 0
    probe_tcp "${DEF_V4_DNS2}" 443 && return 0
    probe_tcp "${DEF_V4_DNS2}" 53 && return 0
    probe_tcp "${DEF_V4_DNS2}" 80 && return 0
    return 1
}

test_v6_conn() {
    if [ -n "${proxy}" ]; then
        parse_proxy_host_port "${proxy}"
        case "${PROXY_HOST}" in
            *:*)
                probe_tcp "${PROXY_HOST}" "${PROXY_PORT}" && return 0
                ;;
        esac
    fi
    probe_tcp "${DEF_V6_DNS1}" 443 && return 0
    probe_tcp "${DEF_V6_DNS1}" 53 && return 0
    probe_tcp "${DEF_V6_DNS1}" 80 && return 0
    probe_tcp "${DEF_V6_DNS2}" 443 && return 0
    probe_tcp "${DEF_V6_DNS2}" 53 && return 0
    probe_tcp "${DEF_V6_DNS2}" 80 && return 0
    return 1
}

get_cur_v4_addr() {
    ip -4 -o addr show scope global dev "$1" 2>/dev/null | awk '{print $4; exit}'
}

get_cur_v4_gw() {
    ip -4 route show default dev "$1" 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="via") {print $(i+1); exit}}'
}

get_cur_v6_addr() {
    ip -6 -o addr show scope global dev "$1" 2>/dev/null | grep -v 'temporary' | awk '{print $4; exit}'
}

get_cur_v6_gw() {
    ip -6 route show default dev "$1" 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="via") {print $(i+1); exit}}'
}

flush_v4() {
    # BusyBox ip 不支持 addr flush scope global，直接按 -4 dev 清理即可
    ip -4 addr flush dev "$1" 2>/dev/null || true
    ip -4 route flush dev "$1" 2>/dev/null || true
}

flush_v6() {
    # 仅删除非 fe80:: 全局 IPv6 地址，兼容 BusyBox ip 且保留 link-local
    ip -6 -o addr show dev "$1" 2>/dev/null \
        | awk '!/fe80:/ && !/FE80:/ {for(i=1;i<=NF;i++) if($i=="inet6") print $(i+1)}' \
        | while IFS= read -r _a; do
            if [ -n "${_a}" ]; then
                ip -6 addr del "${_a}" dev "$1" 2>/dev/null || true
            fi
        done
    ip -6 route flush default dev "$1" 2>/dev/null || true
}

apply_static_v4() {
    _dev="$1"
    _addr="$2"
    _gw="$3"
    flush_v4 "${_dev}"
    ip -4 addr replace "${_addr}" dev "${_dev}" || return 1
    # 两步写法兼容 onlink /32 网关
    ip -4 route replace "${_gw}" dev "${_dev}" 2>/dev/null || true
    ip -4 route replace default via "${_gw}" dev "${_dev}" || return 1
    return 0
}

apply_static_v6() {
    _dev="$1"
    _addr="$2"
    _gw="$3"
    flush_v6 "${_dev}"
    ip -6 addr replace "${_addr}" dev "${_dev}" || return 1
    case "${_gw}" in
        fe80:*|FE80:*)
            ip -6 route replace default via "${_gw}" dev "${_dev}" || return 1
            ;;
        *)
            ip -6 route replace "${_gw}" dev "${_dev}" 2>/dev/null || true
            ip -6 route replace default via "${_gw}" dev "${_dev}" || return 1
            ;;
    esac
    return 0
}

write_resolv_conf() {
    _has_v4="$1"
    _has_v6="$2"
    _tmp="/tmp/resolv.conf.zr"
    : > "${_tmp}"
    if [ -n "${dns}" ]; then
        for _ns in ${dns}; do
            echo "nameserver ${_ns}" >> "${_tmp}"
        done
        cat "${_tmp}" > /etc/resolv.conf
        rm -f "${_tmp}"
        return 0
    fi
    if [ -s /etc/resolv.conf ] && grep -q '^nameserver ' /etc/resolv.conf; then
        rm -f "${_tmp}"
        return 0
    fi
    if [ -n "${host_dns}" ]; then
        for _ns in ${host_dns}; do
            echo "nameserver ${_ns}" >> "${_tmp}"
        done
        cat "${_tmp}" > /etc/resolv.conf
        rm -f "${_tmp}"
        return 0
    fi
    if [ "${_has_v4}" = "1" ]; then
        echo "nameserver ${DEF_V4_DNS1}" >> "${_tmp}"
        echo "nameserver ${DEF_V4_DNS2}" >> "${_tmp}"
    fi
    if [ "${_has_v6}" = "1" ]; then
        echo "nameserver ${DEF_V6_DNS1}" >> "${_tmp}"
        echo "nameserver ${DEF_V6_DNS2}" >> "${_tmp}"
    fi
    cat "${_tmp}" > /etc/resolv.conf
    rm -f "${_tmp}"
}

record_state() {
    _dev="$1"
    _key="$2"
    _val="$3"
    mkdir -p "/dev/netconf/${_dev}"
    printf '%s\n' "${_val}" > "/dev/netconf/${_dev}/${_key}"
}

if [ ! -f "${NET_FILE}" ]; then
    echo "[ERROR] 缺少 ${NET_FILE}" >&2
    exit 1
fi

any_v4=0
any_v6=0

while IFS='|' read -r mac old_v4 old_v4_gw orig_m4 old_v6 old_v6_gw orig_m6 mtu; do
    [ -z "${mac}" ] && continue
    ethx=""
    ethx=$(wait_for_eth "${mac}" || true)
    if [ -z "${ethx}" ]; then
        echo "[WARN] 未找到 MAC 为 ${mac} 的网卡" >&2
        continue
    fi

    log "匹配到网卡 ${ethx} (MAC=${mac})"
    if [ -n "${mtu}" ]; then
        ip link set dev "${ethx}" mtu "${mtu}" 2>/dev/null || true
        log "应用原机 MTU: ${mtu}"
    fi
    ip link set dev "${ethx}" up 2>/dev/null || true
    record_state "${ethx}" "mac" "${mac}"
    record_state "${ethx}" "old_v4" "${old_v4}"
    record_state "${ethx}" "old_v4_gw" "${old_v4_gw}"
    record_state "${ethx}" "orig_m4" "${orig_m4}"
    record_state "${ethx}" "old_v6" "${old_v6}"
    record_state "${ethx}" "old_v6_gw" "${old_v6_gw}"
    record_state "${ethx}" "orig_m6" "${orig_m6}"
    record_state "${ethx}" "mtu" "${mtu}"

    # -------- IPv4（严格按原机采集模式优先）--------
    mode4="none"
    final_v4=""
    final_v4_gw=""
    if [ -n "${old_v4}" ] && [ -n "${old_v4_gw}" ]; then
        if [ "${orig_m4}" = "static" ]; then
            log "原机为静态 IPv4，直接应用静态配置: ${old_v4} via ${old_v4_gw}"
            if apply_static_v4 "${ethx}" "${old_v4}" "${old_v4_gw}" && test_v4_conn; then
                log "静态 IPv4 连通成功: ${old_v4} via ${old_v4_gw}"
                mode4="static"
                final_v4="${old_v4}"
                final_v4_gw="${old_v4_gw}"
                any_v4=1
            else
                log "静态 IPv4 未通过，兜底尝试 DHCPv4..."
                udhcpc -q -n -t 5 -T 3 -i "${ethx}" -s /usr/share/udhcpc/default.script >/dev/null 2>&1 || true
                cur_v4=$(get_cur_v4_addr "${ethx}")
                cur_v4_gw=$(get_cur_v4_gw "${ethx}")
                if [ -n "${cur_v4}" ] && [ -n "${cur_v4_gw}" ] && test_v4_conn; then
                    log "兜底 DHCPv4 连通成功: ${cur_v4} via ${cur_v4_gw}"
                    mode4="dhcp"
                    final_v4="${cur_v4}"
                    final_v4_gw="${cur_v4_gw}"
                    any_v4=1
                else
                    log "IPv4 不通，清空 IPv4 配置以免阻塞下载。"
                    flush_v4 "${ethx}"
                    mode4="none"
                fi
            fi
        else
            log "原机为 DHCPv4，尝试按 MAC 获取 DHCPv4..."
            udhcpc -q -n -t 5 -T 3 -i "${ethx}" -s /usr/share/udhcpc/default.script >/dev/null 2>&1 || true
            cur_v4=$(get_cur_v4_addr "${ethx}")
            cur_v4_gw=$(get_cur_v4_gw "${ethx}")
            if [ -n "${cur_v4}" ] && [ -n "${cur_v4_gw}" ] && test_v4_conn; then
                log "DHCPv4 连通成功: ${cur_v4} via ${cur_v4_gw}"
                mode4="dhcp"
                final_v4="${cur_v4}"
                final_v4_gw="${cur_v4_gw}"
                any_v4=1
            else
                log "DHCPv4 未通过 (cur=${cur_v4:-无}, gw=${cur_v4_gw:-无})，回退静态 IPv4..."
                if apply_static_v4 "${ethx}" "${old_v4}" "${old_v4_gw}" && test_v4_conn; then
                    log "静态 IPv4 连通成功: ${old_v4} via ${old_v4_gw}"
                    mode4="static"
                    final_v4="${old_v4}"
                    final_v4_gw="${old_v4_gw}"
                    any_v4=1
                else
                    log "IPv4 不通，清空 IPv4 配置以免阻塞下载。"
                    flush_v4 "${ethx}"
                    mode4="none"
                fi
            fi
        fi
    fi
    record_state "${ethx}" "mode4" "${mode4}"
    record_state "${ethx}" "addr4" "${final_v4}"
    record_state "${ethx}" "gw4" "${final_v4_gw}"

    # -------- IPv6（严格按原机采集模式优先）--------
    mode6="none"
    final_v6=""
    final_v6_gw=""
    if [ -n "${old_v6}" ] && [ -n "${old_v6_gw}" ] && [ -d /proc/sys/net/ipv6/conf/"${ethx}" ]; then
        if [ "${orig_m6}" = "static" ]; then
            log "原机为静态 IPv6，直接应用静态配置: ${old_v6} via ${old_v6_gw}"
            sysctl -w "net.ipv6.conf.${ethx}.accept_ra=0" >/dev/null 2>&1 || true
            sysctl -w "net.ipv6.conf.${ethx}.autoconf=0" >/dev/null 2>&1 || true
            if apply_static_v6 "${ethx}" "${old_v6}" "${old_v6_gw}" && test_v6_conn; then
                log "静态 IPv6 连通成功: ${old_v6} via ${old_v6_gw}"
                mode6="static"
                final_v6="${old_v6}"
                final_v6_gw="${old_v6_gw}"
                any_v6=1
            else
                log "静态 IPv6 未通过，兜底尝试 IPv6 SLAAC/DHCPv6..."
                sysctl -w "net.ipv6.conf.${ethx}.accept_ra=2" >/dev/null 2>&1 || true
                sysctl -w "net.ipv6.conf.${ethx}.autoconf=1" >/dev/null 2>&1 || true
                if command -v udhcpc6 >/dev/null 2>&1; then
                    timeout 8 udhcpc6 -q -n -i "${ethx}" >/dev/null 2>&1 || true
                fi
                _w=0
                while [ "${_w}" -lt 8 ]; do
                    cur_v6=$(get_cur_v6_addr "${ethx}")
                    cur_v6_gw=$(get_cur_v6_gw "${ethx}")
                    [ -n "${cur_v6}" ] && [ -n "${cur_v6_gw}" ] && break
                    sleep 1
                    _w=$((_w + 1))
                done
                cur_v6=$(get_cur_v6_addr "${ethx}")
                cur_v6_gw=$(get_cur_v6_gw "${ethx}")
                if [ -n "${cur_v6}" ] && [ -n "${cur_v6_gw}" ] && test_v6_conn; then
                    log "兜底 IPv6 动态配置连通成功: ${cur_v6} via ${cur_v6_gw}"
                    mode6="dhcp"
                    final_v6="${cur_v6}"
                    final_v6_gw="${cur_v6_gw}"
                    any_v6=1
                else
                    log "IPv6 不通，清空 IPv6 配置以免阻塞下载。"
                    flush_v6 "${ethx}"
                    mode6="none"
                fi
            fi
        else
            log "原机为动态 IPv6，尝试 SLAAC/DHCPv6..."
            sysctl -w "net.ipv6.conf.${ethx}.accept_ra=2" >/dev/null 2>&1 || true
            sysctl -w "net.ipv6.conf.${ethx}.autoconf=1" >/dev/null 2>&1 || true
            if command -v udhcpc6 >/dev/null 2>&1; then
                timeout 8 udhcpc6 -q -n -i "${ethx}" >/dev/null 2>&1 || true
            fi
            _w=0
            while [ "${_w}" -lt 8 ]; do
                cur_v6=$(get_cur_v6_addr "${ethx}")
                cur_v6_gw=$(get_cur_v6_gw "${ethx}")
                [ -n "${cur_v6}" ] && [ -n "${cur_v6_gw}" ] && break
                sleep 1
                _w=$((_w + 1))
            done
            cur_v6=$(get_cur_v6_addr "${ethx}")
            cur_v6_gw=$(get_cur_v6_gw "${ethx}")
            if [ -n "${cur_v6}" ] && [ -n "${cur_v6_gw}" ] && test_v6_conn; then
                log "IPv6 动态配置连通成功: ${cur_v6} via ${cur_v6_gw}"
                mode6="dhcp"
                final_v6="${cur_v6}"
                final_v6_gw="${cur_v6_gw}"
                any_v6=1
            else
                log "IPv6 动态未通过 (cur=${cur_v6:-无}, gw=${cur_v6_gw:-无})，回退静态 IPv6..."
                if apply_static_v6 "${ethx}" "${old_v6}" "${old_v6_gw}" && test_v6_conn; then
                    log "静态 IPv6 连通成功: ${old_v6} via ${old_v6_gw}"
                    mode6="static"
                    final_v6="${old_v6}"
                    final_v6_gw="${old_v6_gw}"
                    any_v6=1
                else
                    log "IPv6 不通，清空 IPv6 配置以免阻塞下载。"
                    flush_v6 "${ethx}"
                    mode6="none"
                fi
            fi
        fi
    fi
    record_state "${ethx}" "mode6" "${mode6}"
    record_state "${ethx}" "addr6" "${final_v6}"
    record_state "${ethx}" "gw6" "${final_v6_gw}"
done < "${NET_FILE}"

write_resolv_conf "${any_v4}" "${any_v6}"
exit 0
__NET_INIT_EOF__
    chmod 755 "${dst}"
}

emit_install_script() {
    local dst="$1"
    cat <<'__INSTALL_EOF__' > "${dst}"
#!/bin/ash
# shellcheck shell=dash
# Alpine RAMFS 阶段装机脚本（由 /etc/local.d/reinstall.start 拉起）

set -eu

# 1. 若自身路径不是 /trans.sh，先复制一份方便排障重跑
if [ "$0" != "/trans.sh" ]; then
    cp -f "$0" /trans.sh
    chmod 755 /trans.sh
fi

# 2. 立刻移除一次性自启脚本，防止残留
rm -f /etc/local.d/reinstall.start
rm -f /etc/runlevels/default/local

# 3. 释放 ramdisk 默认 50% 限制，并拉起 loopback
mount / -o remount,size=100%
ip link set lo up 2>/dev/null || true

# 3.5 统一日志双写（OpenRC 启动时同步输出至 /dev/console 与 /var/log/zrebuild.log）
LOG_FILE="/var/log/zrebuild.log"
mkdir -p /var/log
if [ -z "${_ZREBUILD_LOGGED:-}" ]; then
    export _ZREBUILD_LOGGED=1
    _rc_file="/tmp/.zrebuild.rc"
    rm -f "${_rc_file}"
    if [ ! -t 1 ] && [ -w /dev/console ]; then
        ( set +e; /trans.sh "$@"; printf '%s\n' "$?" > "${_rc_file}" ) 2>&1 | tee -a "${LOG_FILE}" > /dev/console
    else
        ( set +e; /trans.sh "$@"; printf '%s\n' "$?" > "${_rc_file}" ) 2>&1 | tee -a "${LOG_FILE}"
    fi
    _rc=$(cat "${_rc_file}" 2>/dev/null || echo 1)
    rm -f "${_rc_file}"
    exit "${_rc}"
fi

info() { printf '\033[36m[INFO]\033[0m %s\n' "$*"; }
warn() { printf '\033[33m[WARN]\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[31m[ERROR]\033[0m %s\n' "$*" >&2; exit 1; }

# 清理 traps（避免 nbd0 卡住）
cleanup_nbd() {
    umount /nbd-efi 2>/dev/null || true
    umount /nbd-boot 2>/dev/null || true
    umount /nbd-test 2>/dev/null || true
    umount /nbd/sys 2>/dev/null || true
    umount /nbd/proc 2>/dev/null || true
    umount /nbd/dev 2>/dev/null || true
    umount /nbd 2>/dev/null || true
    if command -v qemu-nbd >/dev/null 2>&1; then
        qemu-nbd -d /dev/nbd0 2>/dev/null || true
    fi
}
trap cleanup_nbd EXIT

# 4. 读取 /configs/env.conf 并导出代理（仅本次装机生效）
ENV_FILE="/configs/env.conf"
[ -f "${ENV_FILE}" ] || die "缺少 ${ENV_FILE}"
distro=""
deb_arch=""
img_url=""
mirror=""
apt_mirror=""
swap_mb="256"
is_in_china="false"
is_virt="false"
main_disk_id=""
username="root"
ssh_port="22"
hostname=""
dns=""
host_dns=""
proxy=""
hold="0"
# shellcheck disable=SC1090
. "${ENV_FILE}"

if [ -n "${proxy:-}" ]; then
    export http_proxy="${proxy}"
    export https_proxy="${proxy}"
    export HTTP_PROXY="${proxy}"
    export HTTPS_PROXY="${proxy}"
    export no_proxy="localhost,127.0.0.1,::1"
    export NO_PROXY="localhost,127.0.0.1,::1"
    info "已启用装机期代理: ${proxy}"
fi

# 5. 确保 modloop 就绪
if command -v rc-service >/dev/null 2>&1; then
    rc-service modloop start 2>/dev/null || true
fi
_kver=$(uname -r)
if [ ! -d "/lib/modules/${_kver}" ]; then
    warn "未检测到 /lib/modules/${_kver}，后续挂载或 nbd 可能失败。"
fi

# 6. NTP 校时（允许失败不中断）
info "尝试 NTP 校时..."
if [ "${is_in_china:-false}" = "true" ]; then
    ntpd -n -q -p ntp.aliyun.com -p pool.ntp.org 2>/dev/null || true
else
    ntpd -n -q -p pool.ntp.org -p time.cloudflare.com 2>/dev/null || true
fi

# 7. 安装并立刻启动应急 SSH
setup_emergency_ssh() {
    info "安装并启动应急 SSH 服务..."
    apk add --no-cache -q openssh-server || die "安装 openssh-server 失败。"

    # 用户准备
    if [ "${username}" != "root" ]; then
        if ! id "${username}" >/dev/null 2>&1; then
            adduser -D -s /bin/ash "${username}" 2>/dev/null || true
        fi
        _target_home="/home/${username}"
    else
        _target_home="/root"
    fi

    if [ -f /configs/ssh_keys ]; then
        mkdir -p "${_target_home}/.ssh"
        chmod 700 "${_target_home}/.ssh"
        cp -f /configs/ssh_keys "${_target_home}/.ssh/authorized_keys"
        chmod 600 "${_target_home}/.ssh/authorized_keys"
        chown -R "${username}:${username}" "${_target_home}/.ssh" 2>/dev/null || true
        passwd -l "${username}" >/dev/null 2>&1 || true
    elif [ -f /configs/password.sha512 ]; then
        _hash=$(cat /configs/password.sha512)
        printf '%s:%s\n' "${username}" "${_hash}" | chpasswd -e
    fi

    mkdir -p /etc/ssh/sshd_config.d
    {
        echo "UseDNS no"
        if [ "${ssh_port}" != "22" ]; then
            echo "Port ${ssh_port}"
        fi
        if [ -f /configs/ssh_keys ]; then
            echo "PasswordAuthentication no"
            [ "${username}" = "root" ] && echo "PermitRootLogin prohibit-password"
        else
            echo "PasswordAuthentication yes"
            [ "${username}" = "root" ] && echo "PermitRootLogin yes"
        fi
    } > /etc/ssh/sshd_config.d/99-zrebuild.conf
    if ! grep -q '^Include /etc/ssh/sshd_config.d/\*.conf' /etc/ssh/sshd_config 2>/dev/null; then
        printf '\nInclude /etc/ssh/sshd_config.d/*.conf\n' >> /etc/ssh/sshd_config
    fi

    ssh-keygen -A >/dev/null 2>&1 || true
    if command -v rc-service >/dev/null 2>&1; then
        rc-service sshd restart >> "${LOG_FILE}" 2>&1 </dev/null \
            || rc-service sshd start >> "${LOG_FILE}" 2>&1 </dev/null \
            || /usr/sbin/sshd >> "${LOG_FILE}" 2>&1 </dev/null
    else
        /usr/sbin/sshd >> "${LOG_FILE}" 2>&1 </dev/null
    fi
    info "应急 SSH 已就绪（用户: ${username}，端口: ${ssh_port}）。"
}

setup_emergency_ssh

# 8. --hold 1：停在此处，不动硬盘
if [ "${hold:-0}" = "1" ]; then
    info "--hold 1 生效：已停留在 Alpine 应急 SSH 环境，未对硬盘做任何修改。"
    info "如需继续安装，可查看 /trans.sh 与 /configs/env.conf。"
    trap - EXIT
    exit 0
fi

# 判定固件模式
IS_EFI=false
[ -d /sys/firmware/efi ] && IS_EFI=true

part_dev() {
    _disk="$1"
    _num="$2"
    case "${_disk}" in
        *[0-9]) printf '%sp%s' "${_disk}" "${_num}" ;;
        *)      printf '%s%s' "${_disk}" "${_num}" ;;
    esac
}

enable_alpine_community_repo() {
    if [ ! -f /etc/apk/repositories ]; then
        return 0
    fi
    _main_repo=$(grep '^http.*/main$' /etc/apk/repositories | head -n 1 || true)
    [ -n "${_main_repo}" ] || return 0
    _comm_repo=$(printf '%s\n' "${_main_repo}" | sed 's|/main$|/community|')
    if [ -n "${_comm_repo}" ] && ! grep -qxF "${_comm_repo}" /etc/apk/repositories; then
        printf '%s\n' "${_comm_repo}" >> /etc/apk/repositories
        info "已启用 Alpine community 仓库: ${_comm_repo}"
    fi
}

# 安装装机依赖
enable_alpine_community_repo
info "安装装机工具链..."
PKGS="parted e2fsprogs e2fsprogs-extra dosfstools lsblk blkid findmnt wipefs util-linux curl qemu-img"
if ${IS_EFI}; then
    PKGS="${PKGS} efibootmgr"
fi
# shellcheck disable=SC2086
apk add --no-cache -q ${PKGS} || die "安装装机工具失败。"

# 按 PTUUID 唯一锁定目标磁盘
find_disk_by_ptuuid() {
    _target=$(printf '%s' "${main_disk_id}" | tr '[:upper:]' '[:lower:]')
    _matched=""
    _count=0
    for _blk in /sys/block/*; do
        _name=$(basename "${_blk}")
        case "${_name}" in
            loop*|sr*|nbd*|ram*|zram*) continue ;;
        esac
        _id=$(fdisk -l "/dev/${_name}" 2>/dev/null \
            | awk -F': ' '/Disk identifier/ {print $2; exit}' \
            | awk '{print $1}' \
            | sed 's/^0[xX]//' \
            | tr '[:upper:]' '[:lower:]' || true)
        if [ -n "${_id}" ] && [ "${_id}" = "${_target}" ]; then
            _matched="${_name}"
            _count=$((_count + 1))
        fi
    done
    [ "${_count}" -eq 1 ] || die "PTUUID (${main_disk_id}) 匹配到 ${_count} 块磁盘，中止以防误删！"
    printf '%s' "${_matched}"
}

DISK=$(find_disk_by_ptuuid)
info "已唯一锁定目标磁盘: /dev/${DISK} (PTUUID=${main_disk_id})"

P1=$(part_dev "${DISK}" 1)
P2=$(part_dev "${DISK}" 2)
P3=$(part_dev "${DISK}" 3)

# 估算镜像体积以决定临时 installer 分区大小
img_bytes=$(curl -fsSLI --connect-timeout 15 --max-time 30 "${img_url}" 2>/dev/null \
    | awk 'BEGIN{IGNORECASE=1} /^content-length:/ {val=$2} END{gsub("\r","",val); print val}' || true)
case "${img_bytes}" in
    ''|*[!0-9]*) img_mib=1500 ;;
    *) img_mib=$(( (img_bytes / 1048576) + 1 )) ;;
esac
installer_mib=$(( img_mib + 512 ))
[ "${installer_mib}" -lt 1536 ] && installer_mib=1536
info "Cloud Image 估算大小: ${img_mib} MiB，临时 installer 分区大小: ${installer_mib} MiB"

# 擦除旧分区表并建立统一 GPT 分区
info "正在重建 GPT 分区表..."
wipefs -a -f "/dev/${DISK}" >/dev/null 2>&1 || true
parted -s -- "/dev/${DISK}" mklabel gpt

if ${IS_EFI}; then
    parted -s -- "/dev/${DISK}" mkpart ESP fat32 1MiB 101MiB
    parted -s -- "/dev/${DISK}" set 1 esp on
    parted -s -- "/dev/${DISK}" mkpart os ext4 101MiB "-${installer_mib}MiB"
    parted -s -- "/dev/${DISK}" mkpart installer ext4 "-${installer_mib}MiB" 100%
else
    parted -s -- "/dev/${DISK}" mkpart bios_grub 1MiB 2MiB
    parted -s -- "/dev/${DISK}" set 1 bios_grub on
    parted -s -- "/dev/${DISK}" mkpart os ext4 2MiB "-${installer_mib}MiB"
    parted -s -- "/dev/${DISK}" mkpart installer ext4 "-${installer_mib}MiB" 100%
fi

partprobe "/dev/${DISK}" 2>/dev/null || true
if command -v mdev >/dev/null 2>&1; then
    mdev -s 2>/dev/null || true
fi
sleep 2

if [ ! -b "/dev/${P1}" ] || [ ! -b "/dev/${P2}" ] || [ ! -b "/dev/${P3}" ]; then
    die "新建分区设备节点未就绪: ${P1} ${P2} ${P3}"
fi

if ! ${IS_EFI}; then
    dd if=/dev/zero of="/dev/${P1}" bs=1M count=1 2>/dev/null || true
fi
mkfs.ext4 -F -L installer "/dev/${P3}" >/dev/null

# 下载 Cloud Image 至临时 installer 分区
mkdir -p /installer
mount "/dev/${P3}" /installer
info "正在下载 Cloud Image 至 /installer/os.qcow2 ..."
curl -fSL --retry 3 --connect-timeout 20 -o /installer/os.qcow2 "${img_url}" \
    || die "下载 Cloud Image 失败: ${img_url}"

# 连接 qcow2 并动态探测镜像内分区
info "正在挂载 qcow2 镜像..."
modprobe nbd max_part=63 || die "加载 nbd 内核模块失败。"
qemu-nbd -c /dev/nbd0 /installer/os.qcow2 || die "qemu-nbd 连接失败。"
sleep 1
partprobe /dev/nbd0 2>/dev/null || true
if command -v mdev >/dev/null 2>&1; then
    mdev -s 2>/dev/null || true
fi
sleep 2

os_part=""
boot_part=""
efi_part=""
mkdir -p /nbd-test

for _p in /dev/nbd0p*; do
    [ -b "${_p}" ] || continue
    _fstype=$(blkid -o value -s TYPE "${_p}" 2>/dev/null || true)
    case "${_fstype}" in
        ext2|ext3|ext4|xfs|btrfs|vfat|fat) ;;
        *) continue ;;
    esac
    if mount -o ro "${_p}" /nbd-test 2>/dev/null; then
        if [ -f /nbd-test/etc/os-release ]; then
            os_part="${_p}"
        elif find /nbd-test -maxdepth 1 \( -type f -o -type l \) \
            \( -name 'vmlinuz*' -o -name 'initrd*' -o -name 'initramfs*' \) 2>/dev/null | grep -q .; then
            # 仅当非根分区顶层含有内核或 initrd 时视作独立 /boot 分区
            boot_part="${_p}"
        fi
        if find /nbd-test -type f -ipath '/nbd-test/EFI/*.efi' 2>/dev/null | grep -q .; then
            efi_part="${_p}"
        fi
        umount /nbd-test
    fi
done

[ -n "${os_part}" ] || die "未在 Cloud Image 中探测到包含 /etc/os-release 的根分区。"
info "镜像分区探测结果: os=${os_part} boot=${boot_part:-无} efi=${efi_part:-无}"

os_uuid=$(blkid -o value -s UUID "${os_part}" 2>/dev/null || true)
os_label=$(blkid -o value -s LABEL "${os_part}" 2>/dev/null || true)

if ${IS_EFI}; then
    efi_uuid=""
    if [ -n "${efi_part}" ]; then
        efi_uuid=$(blkid -o value -s UUID "${efi_part}" 2>/dev/null | tr -d '-' || true)
    fi
    if printf '%s' "${efi_uuid}" | grep -qE '^[0-9A-Fa-f]{8}$'; then
        mkfs.vfat -F 32 -n EFI -i "${efi_uuid}" "/dev/${P1}" >/dev/null
    else
        mkfs.vfat -F 32 -n EFI "/dev/${P1}" >/dev/null
    fi
fi

# 使用目标系统自带的 mkfs.ext4 格式化根分区 P2，避免 Alpine e2fsprogs 新特性导致 GRUB 报错
info "调用目标系统自带 mkfs.ext4 格式化 /dev/${P2} ..."
mkdir -p /nbd /nbd-boot /nbd-efi
mount -o ro "${os_part}" /nbd
mount --bind /dev /nbd/dev
mount --bind /proc /nbd/proc
mount --bind /sys /nbd/sys

set -- chroot /nbd mkfs.ext4 -F
[ -n "${os_label}" ] && set -- "$@" -L "${os_label}"
[ -n "${os_uuid}" ] && set -- "$@" -U "${os_uuid}"
set -- "$@" "/dev/${P2}"
"$@" >/dev/null || die "使用目标系统 mkfs.ext4 格式化 /dev/${P2} 失败。"

umount /nbd/sys
umount /nbd/proc
umount /nbd/dev
umount /nbd

# 挂载目标分区并复制文件
mkdir -p /os
mount -o noatime "/dev/${P2}" /os
if ${IS_EFI}; then
    mkdir -p /os/boot/efi
    mount -o umask=0077 "/dev/${P1}" /os/boot/efi
fi

info "正在复制根文件系统..."
mount -o ro "${os_part}" /nbd
cp -a /nbd/. /os/
umount /nbd

if [ -n "${boot_part}" ] && [ "${boot_part}" != "${os_part}" ]; then
    info "正在合并独立 /boot 分区至 /os/boot/ ..."
    mount -o ro "${boot_part}" /nbd-boot
    cp -a /nbd-boot/. /os/boot/
    umount /nbd-boot
fi

if ${IS_EFI} && [ -n "${efi_part}" ] && [ "${efi_part}" != "${os_part}" ] && [ "${efi_part}" != "${boot_part}" ]; then
    info "正在复制镜像 EFI 文件至 /os/boot/efi/ ..."
    mount -o ro "${efi_part}" /nbd-efi
    cp -a /nbd-efi/. /os/boot/efi/
    umount /nbd-efi
fi

# 断开 nbd 并删除临时 installer 分区，将根分区扩容至 100%
info "断开 qcow2 并扩容根分区至 100%..."
qemu-nbd -d /dev/nbd0 2>/dev/null || true
umount /installer
trap - EXIT

if ${IS_EFI}; then
    umount /os/boot/efi
fi
umount /os

parted -s -- "/dev/${DISK}" rm 3
parted -s -- "/dev/${DISK}" resizepart 2 100%
partprobe "/dev/${DISK}" 2>/dev/null || true
sleep 1

e2fsck_rc=0
e2fsck -p -f "/dev/${P2}" || e2fsck_rc=$?
[ "${e2fsck_rc}" -le 1 ] || die "e2fsck 校验 /dev/${P2} 失败（退出码: ${e2fsck_rc}）"
resize2fs "/dev/${P2}" >/dev/null || die "resize2fs 扩容 /dev/${P2} 失败。"

mount -o noatime "/dev/${P2}" /os
if ${IS_EFI}; then
    mkdir -p /os/boot/efi
    mount -o umask=0077 "/dev/${P1}" /os/boot/efi
fi

# ============================================================
# chroot 定制阶段
# ============================================================
mem_kb=$(awk '/^MemTotal:/ {print $2}' /proc/meminfo)
SWAP_CREATED=false
if [ "${mem_kb}" -lt 1048576 ]; then
    info "内存 < 1024MB，创建临时 /os/swapfile (1024MB)..."
    dd if=/dev/zero of=/os/swapfile bs=1M count=1024 status=none 2>/dev/null || dd if=/dev/zero of=/os/swapfile bs=1M count=1024
    chmod 600 /os/swapfile
    mkswap /os/swapfile >/dev/null
    swapon /os/swapfile
    SWAP_CREATED=true
fi

# 清理 Alpine mdev 残留的旧宿主/旧 nbd/旧 installer 软链，按当前真实分区重建 /dev/disk/by-*
# （防止 Ubuntu 26.04 dracut 扫描 /dev/disk/by-uuid 时把旧宿主 UUID 编进新 initrd）
rm -rf /dev/disk/by-uuid /dev/disk/by-partuuid /dev/disk/by-label /dev/disk/by-partlabel
if command -v mdev >/dev/null 2>&1; then
    mdev -s 2>/dev/null || true
fi

# 挂载伪文件系统
mount --bind /dev /os/dev
mount --bind /dev/pts /os/dev/pts
mount --bind /proc /os/proc
mount --bind /sys /os/sys
mount --bind /run /os/run 2>/dev/null || true
if ${IS_EFI} && [ -d /sys/firmware/efi/efivars ]; then
    mount --bind /sys/firmware/efi/efivars /os/sys/firmware/efi/efivars 2>/dev/null || true
fi

# 临时复制 resolv.conf 供 chroot 内 apt 使用
rm -f /os/etc/resolv.conf
cp -f /etc/resolv.conf /os/etc/resolv.conf

# 辅助函数：chroot 内带临时代理执行 apt-get（不落盘代理配置）
chroot_apt() {
    if [ -n "${proxy:-}" ]; then
        chroot /os env \
            DEBIAN_FRONTEND=noninteractive \
            http_proxy="${proxy}" \
            https_proxy="${proxy}" \
            HTTP_PROXY="${proxy}" \
            HTTPS_PROXY="${proxy}" \
            no_proxy="localhost,127.0.0.1,::1" \
            NO_PROXY="localhost,127.0.0.1,::1" \
            apt-get "$@"
    else
        chroot /os env DEBIAN_FRONTEND=noninteractive apt-get "$@"
    fi
}

# 生成干净 /etc/fstab（仅 / 与 UEFI 下的 /boot/efi）
new_os_uuid=$(blkid -o value -s UUID "/dev/${P2}")
new_os_partuuid=$(blkid -o value -s PARTUUID "/dev/${P2}")
info "写入干净 /etc/fstab (root UUID=${new_os_uuid})..."
cat <<EOF > /os/etc/fstab
UUID=${new_os_uuid} / ext4 defaults,noatime 0 1
EOF
if ${IS_EFI}; then
    new_efi_uuid=$(blkid -o value -s UUID "/dev/${P1}")
    printf 'UUID=%s /boot/efi vfat umask=0077 0 1\n' "${new_efi_uuid}" >> /os/etc/fstab
fi

# 软件源替换（装机源与新系统 APT 源解耦；国内未指定 apt_mirror 时临时加速并在收尾还原官方源）
APT_TEMP_REPLACED=false
APT_BAK_DIR="/tmp/apt-sources-orig"

apt_source_files() {
    if [ "${distro}" = "debian" ]; then
        printf '%s\n' \
            /os/etc/apt/mirrors/debian.list \
            /os/etc/apt/mirrors/debian-security.list \
            /os/etc/apt/sources.list.d/debian.sources \
            /os/etc/apt/sources.list
    else
        printf '%s\n' \
            /os/etc/apt/sources.list.d/ubuntu.sources \
            /os/etc/apt/sources.list
    fi
}

apply_apt_mirror_host() {
    _m="$1"
    if [ "${distro}" = "debian" ]; then
        for _f in $(apt_source_files); do
            [ -f "${_f}" ] || continue
            sed -i \
                -e "s|http://deb\.debian\.org/debian-security|https://${_m}/debian-security|g" \
                -e "s|https://deb\.debian\.org/debian-security|https://${_m}/debian-security|g" \
                -e "s|http://security\.debian\.org/debian-security|https://${_m}/debian-security|g" \
                -e "s|https://security\.debian\.org/debian-security|https://${_m}/debian-security|g" \
                -e "s|http://deb\.debian\.org/debian|https://${_m}/debian|g" \
                -e "s|https://deb\.debian\.org/debian|https://${_m}/debian|g" \
                "${_f}"
        done
    else
        _u_path="ubuntu"
        [ "${deb_arch}" = "arm64" ] && _u_path="ubuntu-ports"
        for _f in $(apt_source_files); do
            [ -f "${_f}" ] || continue
            sed -i \
                -e "s|http://archive\.ubuntu\.com/ubuntu|https://${_m}/ubuntu|g" \
                -e "s|https://archive\.ubuntu\.com/ubuntu|https://${_m}/ubuntu|g" \
                -e "s|http://ports\.ubuntu\.com/ubuntu-ports|https://${_m}/ubuntu-ports|g" \
                -e "s|https://ports\.ubuntu\.com/ubuntu-ports|https://${_m}/ubuntu-ports|g" \
                -e "s|http://security\.ubuntu\.com/ubuntu|https://${_m}/${_u_path}|g" \
                -e "s|https://security\.ubuntu\.com/ubuntu|https://${_m}/${_u_path}|g" \
                "${_f}"
        done
    fi
}

replace_apt_sources() {
    if [ -n "${apt_mirror:-}" ]; then
        info "将新系统 APT 源替换为: ${apt_mirror}"
        apply_apt_mirror_host "${apt_mirror}"
    elif [ "${is_in_china:-false}" = "true" ]; then
        _tmp_m="${mirror:-mirror.nju.edu.cn}"
        info "国内装机期临时使用 ${_tmp_m} 加速 apt 安装（收尾后还原官方源）..."
        rm -rf "${APT_BAK_DIR}"
        for _f in $(apt_source_files); do
            [ -f "${_f}" ] || continue
            _rel="${_f#/os/}"
            mkdir -p "${APT_BAK_DIR}/$(dirname "${_rel}")"
            cp -a "${_f}" "${APT_BAK_DIR}/${_rel}"
        done
        apply_apt_mirror_host "${_tmp_m}"
        APT_TEMP_REPLACED=true
    fi
}

restore_apt_sources_if_temp() {
    if ${APT_TEMP_REPLACED} && [ -d "${APT_BAK_DIR}" ]; then
        cp -a "${APT_BAK_DIR}/." /os/
        rm -rf "${APT_BAK_DIR}"
        find /os/var/lib/apt/lists -maxdepth 1 -type f -delete 2>/dev/null || true
        info "已还原新系统 APT 源为官方默认源。"
    fi
}

replace_apt_sources

info "更新软件包索引..."
chroot_apt update -qq

if ! ${IS_EFI}; then
    printf 'grub-pc grub-pc/install_devices multiselect /dev/%s\ngrub-pc grub-pc/install_devices_empty boolean false\n' "${DISK}" \
        | chroot /os debconf-set-selections
fi

if [ "${distro}" = "debian" ]; then
    info "执行 Debian 定制（统一安装标准内核 linux-image-${deb_arch}）..."
    _old_k=$(chroot /os apt-mark showmanual 'linux-image*' 'linux-headers*' 2>/dev/null || true)
    if [ -n "${_old_k}" ]; then
        # shellcheck disable=SC2086
        chroot /os apt-mark auto ${_old_k} >/dev/null 2>&1 || true
    fi

    _grub_pkg="grub-pc"
    ${IS_EFI} && _grub_pkg="grub-efi-${deb_arch} efibootmgr dosfstools"
    # shellcheck disable=SC2086
    chroot_apt install -y openssh-server systemd-timesyncd netplan.io "linux-image-${deb_arch}" ${_grub_pkg}
    # shellcheck disable=SC2086
    chroot /os apt-mark manual openssh-server systemd-timesyncd netplan.io "linux-image-${deb_arch}" ${_grub_pkg} >/dev/null 2>&1 || true

    # 清除多余 cloud 内核
    chroot_apt autoremove --purge -y

    # 移除隐藏 GRUB 菜单配置
    rm -f /os/etc/default/grub.d/10_cloud.cfg /os/etc/default/grub.d/15_timeout.cfg

    # 清理 cloud-init（若存在）
    if chroot /os dpkg -l cloud-init >/dev/null 2>&1; then
        chroot_apt purge -y cloud-init || true
        chroot_apt autoremove --purge -y || true
    fi
    rm -rf /os/etc/cloud /os/var/lib/cloud
else
    info "执行 Ubuntu 定制..."
    # 关键：在删除 cloud-init 之前，先将 netplan.io 标记为 manual！
    chroot /os apt-mark manual netplan.io >/dev/null 2>&1 || true

    _old_k=$(chroot /os apt-mark showmanual linux-generic linux-virtual linux-kvm 'linux-image*' 'linux-headers*' 2>/dev/null || true)
    if [ -n "${_old_k}" ]; then
        # shellcheck disable=SC2086
        chroot /os apt-mark auto ${_old_k} >/dev/null 2>&1 || true
    fi

    _u_flavor="generic"
    [ "${is_virt:-false}" = "true" ] && _u_flavor="virtual"
    info "选择 Ubuntu 内核风味: linux-image-${_u_flavor}"
    chroot_apt install -y "linux-image-${_u_flavor}"
    # 显式标回 manual，避免已安装且升级的 auto 内核包被后续 autoremove 误删
    chroot /os apt-mark manual "linux-image-${_u_flavor}" >/dev/null 2>&1 || true

    # 确保 ssh 与 netplan 存在
    chroot_apt install -y openssh-server netplan.io
    chroot /os apt-mark manual openssh-server netplan.io >/dev/null 2>&1 || true

    # 安装当前固件架构 GRUB 并精准清理另一架构多余包（避免 apt-get 正则通配符漏删）
    if ${IS_EFI}; then
        chroot_apt install -y "grub-efi-${deb_arch}" efibootmgr dosfstools
        chroot /os apt-mark manual "grub-efi-${deb_arch}" efibootmgr dosfstools >/dev/null 2>&1 || true
        # shellcheck disable=SC2016
        _extra_grub=$(chroot /os dpkg-query -W -f='${Status}\t${Package}\n' 'grub-pc' 'grub-pc-bin' 2>/dev/null \
            | awk -F'\t' '$1 ~ / (installed|config-files)$/ {print $2}' || true)
    else
        chroot_apt install -y grub-pc
        chroot /os apt-mark manual grub-pc >/dev/null 2>&1 || true
        # shellcheck disable=SC2016
        _extra_grub=$(chroot /os dpkg-query -W -f='${Status}\t${Package}\n' 'grub-efi-*' 'shim*' 2>/dev/null \
            | awk -F'\t' '$1 ~ / (installed|config-files)$/ {print $2}' || true)
    fi
    if [ -n "${_extra_grub}" ]; then
        # shellcheck disable=SC2086
        chroot_apt purge -y --allow-remove-essential ${_extra_grub}
    fi

    # 清除 cloud-init（含 Ubuntu 25.04+ 拆分的 cloud-init-base）
    # shellcheck disable=SC2016
    _ci_pkgs=$(chroot /os dpkg-query -W -f='${Status}\t${Package}\n' 'cloud-init' 'cloud-init-base' 2>/dev/null \
        | awk -F'\t' '$1 ~ / (installed|config-files)$/ {print $2}' || true)
    if [ -n "${_ci_pkgs}" ]; then
        # shellcheck disable=SC2086
        chroot_apt purge -y ${_ci_pkgs} || true
    fi
    rm -rf /os/etc/cloud /os/var/lib/cloud
    chroot_apt autoremove --purge -y

    # 修复 /boot/efi/EFI/ubuntu/grub.cfg 中的 UUID 与独立 /boot 路径
    _efi_u_cfg="/os/boot/efi/EFI/ubuntu/grub.cfg"
    if ${IS_EFI} && [ -f "${_efi_u_cfg}" ]; then
        sed -Ei "s|[0-9a-f-]{36}|${new_os_uuid}|gi" "${_efi_u_cfg}"
        sed -i "s|'/grub'|'/boot/grub'|g" "${_efi_u_cfg}"
    fi

    # 修复 /etc/default/grub.d/40-force-partuuid.cfg
    _force_pu="/os/etc/default/grub.d/40-force-partuuid.cfg"
    if [ -f "${_force_pu}" ]; then
        if [ "${is_virt:-false}" = "true" ]; then
            sed -i "s/^GRUB_FORCE_PARTUUID=.*/GRUB_FORCE_PARTUUID=${new_os_partuuid}/" "${_force_pu}"
        else
            sed -i "/^GRUB_FORCE_PARTUUID=/d" "${_force_pu}"
        fi
    fi
fi

# 所有 chroot_apt 操作完成后，如曾临时加速则还原为官方源
restore_apt_sources_if_temp

# 主机名配置（未指定且镜像内为空时兜底为发行版名）
_target_host="${hostname:-}"
if [ -z "${_target_host}" ]; then
    if [ -s /os/etc/hostname ]; then
        _target_host=$(tr -d '[:space:]' < /os/etc/hostname || true)
    fi
    [ -n "${_target_host}" ] || _target_host="${distro}"
fi
info "配置主机名: ${_target_host}"
printf '%s\n' "${_target_host}" > /os/etc/hostname
if grep -q '^127\.0\.1\.1' /os/etc/hosts 2>/dev/null; then
    sed -i "s/^127\.0\.1\.1.*/127.0.1.1\t${_target_host}/" /os/etc/hosts
else
    printf '127.0.1.1\t%s\n' "${_target_host}" >> /os/etc/hosts
fi

# 预设默认时区与唯一 machine-id，避免首次开机弹出 systemd-firstboot 交互向导
if [ -f /os/usr/share/zoneinfo/Etc/UTC ]; then
    ln -sf /usr/share/zoneinfo/Etc/UTC /os/etc/localtime
    printf 'Etc/UTC\n' > /os/etc/timezone
fi
rm -f /os/etc/machine-id /os/var/lib/dbus/machine-id
if [ -x /os/usr/bin/systemd-machine-id-setup ] || [ -x /os/bin/systemd-machine-id-setup ]; then
    chroot /os systemd-machine-id-setup >/dev/null 2>&1 || true
fi

# 用户与凭据配置
if [ "${username}" != "root" ]; then
    if ! chroot /os id "${username}" >/dev/null 2>&1; then
        chroot /os useradd -m -s /bin/bash "${username}"
    fi
    if chroot /os command -v sudo >/dev/null 2>&1 || [ -d /os/etc/sudoers.d ]; then
        mkdir -p /os/etc/sudoers.d
        printf '%s ALL=(ALL:ALL) NOPASSWD:ALL\n' "${username}" > "/os/etc/sudoers.d/90-${username}"
        chmod 0440 "/os/etc/sudoers.d/90-${username}"
    fi
    _os_home="/os/home/${username}"
else
    _os_home="/os/root"
fi

if [ -f /configs/ssh_keys ]; then
    mkdir -p "${_os_home}/.ssh"
    chmod 700 "${_os_home}/.ssh"
    cp -f /configs/ssh_keys "${_os_home}/.ssh/authorized_keys"
    chmod 600 "${_os_home}/.ssh/authorized_keys"
    chroot /os chown -R "${username}:${username}" "${_os_home#/os}/.ssh"
    chroot /os passwd -l "${username}" >/dev/null 2>&1 || true
elif [ -f /configs/password.sha512 ]; then
    _hash=$(cat /configs/password.sha512)
    printf '%s:%s\n' "${username}" "${_hash}" | chroot /os chpasswd -e
fi

# SSH drop-in：删除 Ubuntu 60-cloudimg-settings.conf，写入低优先级 99-zrebuild.conf
# 默认 22 端口不写 Port 行，避免与后续 vps_init.sh 的 90-vps-init.conf 叠加双监听
rm -f /os/etc/ssh/sshd_config.d/60-cloudimg-settings.conf
mkdir -p /os/etc/ssh/sshd_config.d
{
    echo "# Managed by zrebuild.sh (lower priority than 90-vps-init.conf)"
    if [ "${ssh_port}" != "22" ]; then
        echo "Port ${ssh_port}"
    fi
    if [ -f /configs/ssh_keys ]; then
        echo "PasswordAuthentication no"
        [ "${username}" = "root" ] && echo "PermitRootLogin prohibit-password"
    else
        echo "PasswordAuthentication yes"
        [ "${username}" = "root" ] && echo "PermitRootLogin yes"
    fi
} > /os/etc/ssh/sshd_config.d/99-zrebuild.conf

if ! grep -q '^Include /etc/ssh/sshd_config.d/\*.conf' /os/etc/ssh/sshd_config 2>/dev/null; then
    printf '\nInclude /etc/ssh/sshd_config.d/*.conf\n' >> /os/etc/ssh/sshd_config
fi
chroot /os ssh-keygen -A >/dev/null 2>&1 || die "生成目标系统 SSH 主机密钥失败。"
mkdir -p /os/run/sshd
chmod 0755 /os/run/sshd
chroot /os /usr/sbin/sshd -t || die "目标系统 sshd 配置自检失败（sshd -t）。"
chroot /os systemctl disable ssh.socket >/dev/null 2>&1 || true
chroot /os systemctl enable ssh.service >/dev/null 2>&1 || chroot /os systemctl enable sshd.service >/dev/null 2>&1 || true

# 无状态 Netplan 配置（match.macaddress + 不写 set-name + dhcp-identifier: mac）
info "生成无状态 Netplan 配置 (/etc/netplan/01-reinstall.yaml)..."
rm -f /os/etc/netplan/*.yaml /os/etc/netplan/*.yml
mkdir -p /os/etc/netplan
NP_FILE="/os/etc/netplan/01-reinstall.yaml"
{
    echo "network:"
    echo "  version: 2"
    echo "  renderer: networkd"
    echo "  ethernets:"
} > "${NP_FILE}"

_idx=0
write_netplan_iface() {
    _mac="$1"
    _m4="$2"
    _a4="$3"
    _g4="$4"
    _m6="$5"
    _a6="$6"
    _g6="$7"
    _mtu="${8:-}"

    _name="zrebuild${_idx}"
    _idx=$((_idx + 1))

    _eff_dns=""
    if [ -n "${dns:-}" ]; then
        _eff_dns="${dns}"
    elif [ "${_m4}" = "static" ] || [ "${_m6}" = "static" ]; then
        for _ns in ${host_dns:-}; do
            case "${_ns}" in
                *:*)
                    if [ "${_m6}" != "none" ]; then
                        _eff_dns="${_eff_dns} ${_ns}"
                    fi
                    ;;
                *)
                    if [ "${_m4}" != "none" ]; then
                        _eff_dns="${_eff_dns} ${_ns}"
                    fi
                    ;;
            esac
        done
        _eff_dns=$(printf '%s' "${_eff_dns}" | sed 's/^ *//')
        if [ -z "${_eff_dns}" ]; then
            if [ "${is_in_china:-false}" = "true" ]; then
                if [ "${_m4}" = "static" ]; then
                    _eff_dns="${_eff_dns} 223.5.5.5 119.29.29.29"
                fi
                if [ "${_m6}" = "static" ]; then
                    _eff_dns="${_eff_dns} 2400:3200::1 2402:4e00::"
                fi
            else
                if [ "${_m4}" = "static" ]; then
                    _eff_dns="${_eff_dns} 1.1.1.1 8.8.8.8"
                fi
                if [ "${_m6}" = "static" ]; then
                    _eff_dns="${_eff_dns} 2606:4700:4700::1111 2001:4860:4860::8888"
                fi
            fi
            _eff_dns=$(printf '%s' "${_eff_dns}" | sed 's/^ *//')
        fi
    fi

    {
        echo "    ${_name}:"
        echo "      match:"
        echo "        macaddress: \"${_mac}\""
        if [ -n "${_mtu}" ]; then
            echo "      mtu: ${_mtu}"
        fi
        if [ "${_m4}" = "dhcp" ]; then
            echo "      dhcp4: true"
            echo "      dhcp-identifier: mac"
            if [ -n "${dns:-}" ]; then
                echo "      dhcp4-overrides:"
                echo "        use-dns: false"
            fi
        else
            echo "      dhcp4: false"
        fi
        if [ "${_m6}" = "dhcp" ]; then
            echo "      dhcp6: true"
            echo "      accept-ra: true"
            if [ -n "${dns:-}" ]; then
                echo "      dhcp6-overrides:"
                echo "        use-dns: false"
            fi
        else
            echo "      dhcp6: false"
        fi

        if { [ "${_m4}" = "static" ] && [ -n "${_a4}" ]; } || { [ "${_m6}" = "static" ] && [ -n "${_a6}" ]; }; then
            echo "      addresses:"
            if [ "${_m4}" = "static" ] && [ -n "${_a4}" ]; then
                echo "        - ${_a4}"
            fi
            if [ "${_m6}" = "static" ] && [ -n "${_a6}" ]; then
                echo "        - ${_a6}"
            fi
            if { [ "${_m4}" = "static" ] && [ -n "${_g4}" ]; } || { [ "${_m6}" = "static" ] && [ -n "${_g6}" ]; }; then
                echo "      routes:"
                if [ "${_m4}" = "static" ] && [ -n "${_g4}" ]; then
                    echo "        - to: default"
                    echo "          via: ${_g4}"
                    echo "          on-link: true"
                fi
                if [ "${_m6}" = "static" ] && [ -n "${_g6}" ]; then
                    echo "        - to: default"
                    echo "          via: ${_g6}"
                    echo "          on-link: true"
                fi
            fi
        fi

        if [ -n "${_eff_dns}" ]; then
            echo "      nameservers:"
            echo "        addresses:"
            for _ns in ${_eff_dns}; do
                echo "          - ${_ns}"
            done
        fi
    } >> "${NP_FILE}"
}

_wrote_np=0
if [ -d /dev/netconf ]; then
    for _dir in /dev/netconf/*; do
        [ -d "${_dir}" ] || continue
        _mac=$(cat "${_dir}/mac" 2>/dev/null || true)
        [ -n "${_mac}" ] || continue
        _m4=$(cat "${_dir}/mode4" 2>/dev/null || echo "none")
        _a4=$(cat "${_dir}/addr4" 2>/dev/null || true)
        _g4=$(cat "${_dir}/gw4" 2>/dev/null || true)
        _m6=$(cat "${_dir}/mode6" 2>/dev/null || echo "none")
        _a6=$(cat "${_dir}/addr6" 2>/dev/null || true)
        _g6=$(cat "${_dir}/gw6" 2>/dev/null || true)
        _mtu=$(cat "${_dir}/mtu" 2>/dev/null || true)
        if [ "${_m4}" = "none" ] && [ "${_m6}" = "none" ]; then
            _om4=$(cat "${_dir}/orig_m4" 2>/dev/null || echo "none")
            _om6=$(cat "${_dir}/orig_m6" 2>/dev/null || echo "none")
            _ov4=$(cat "${_dir}/old_v4" 2>/dev/null || true)
            _og4=$(cat "${_dir}/old_v4_gw" 2>/dev/null || true)
            _ov6=$(cat "${_dir}/old_v6" 2>/dev/null || true)
            _og6=$(cat "${_dir}/old_v6_gw" 2>/dev/null || true)
            if [ "${_om4}" = "dhcp" ]; then
                _m4="dhcp"
            elif [ -n "${_ov4}" ] && [ -n "${_og4}" ]; then
                _m4="static"; _a4="${_ov4}"; _g4="${_og4}"
            fi
            if [ "${_om6}" = "dhcp" ]; then
                _m6="dhcp"
            elif [ -n "${_ov6}" ] && [ -n "${_og6}" ]; then
                _m6="static"; _a6="${_ov6}"; _g6="${_og6}"
            fi
            if [ "${_m4}" != "none" ] || [ "${_m6}" != "none" ]; then
                warn "网卡 ${_mac} initrd 探测未记录有效模式，已按原机采集模式回退兜底。"
            fi
        fi
        write_netplan_iface "${_mac}" "${_m4}" "${_a4}" "${_g4}" "${_m6}" "${_a6}" "${_g6}" "${_mtu}"
        _wrote_np=1
    done
fi

if [ "${_wrote_np}" -eq 0 ] && [ -f /configs/net.conf ]; then
    while IFS='|' read -r _mac _o4 _og4 _om4 _o6 _og6 _om6 _mtu; do
        [ -z "${_mac}" ] && continue
        _m4="${_om4:-none}"
        if [ "${_m4}" = "none" ] && [ -n "${_o4}" ] && [ -n "${_og4}" ]; then
            _m4="static"
        fi
        _m6="${_om6:-none}"
        if [ "${_m6}" = "none" ] && [ -n "${_o6}" ] && [ -n "${_og6}" ]; then
            _m6="static"
        fi
        write_netplan_iface "${_mac}" "${_m4}" "${_o4}" "${_og4}" "${_m6}" "${_o6}" "${_og6}" "${_mtu}"
    done < /configs/net.conf
fi

chmod 600 "${NP_FILE}"
chroot /os systemctl enable systemd-networkd systemd-resolved >/dev/null 2>&1 || true
chroot /os netplan generate || die "netplan generate 校验失败，请检查 /os/etc/netplan/01-reinstall.yaml"
rm -f /os/etc/resolv.conf
ln -sf ../run/systemd/resolve/stub-resolv.conf /os/etc/resolv.conf

# 探测可用串口并写入 GRUB 控制台配置
_console_cmdline=""
for _t in ttyS0 ttyAMA0 tty0; do
    if [ -c "/dev/${_t}" ] && stty -g -F "/dev/${_t}" >/dev/null 2>&1; then
        _console_cmdline="${_console_cmdline} console=${_t}"
    fi
done
_console_cmdline=$(printf '%s' "${_console_cmdline}" | sed 's/^ *//')
if [ -n "${_console_cmdline}" ] && [ -d /os/etc/default/grub.d ]; then
    # shellcheck disable=SC2016
    printf 'GRUB_CMDLINE_LINUX_DEFAULT="$GRUB_CMDLINE_LINUX_DEFAULT %s"\n' "${_console_cmdline}" \
        > /os/etc/default/grub.d/99-zrebuild-console.cfg
fi

# 安装 GRUB 引导
info "正在安装 GRUB 引导..."
if ${IS_EFI}; then
    chroot /os grub-install --efi-directory=/boot/efi --removable
    chroot /os grub-install --efi-directory=/boot/efi

    # 清理指向不存在 GPT PARTUUID 的旧无效 NVRAM 条目
    _valid_pu=$(lsblk -rno PARTUUID 2>/dev/null | tr '[:upper:]' '[:lower:]' || true)
    efibootmgr 2>/dev/null | grep -E '^Boot[0-9a-fA-F]{4}.*HD\(.*,GPT,' | while IFS= read -r _line; do
        _pu=$(printf '%s' "${_line}" | sed -n 's/.*HD([^,]*,GPT,\([^,]*\),.*/\1/p' | tr '[:upper:]' '[:lower:]')
        _idx=$(printf '%s' "${_line}" | awk '{print $1}' | sed -e 's/^Boot//' -e 's/\*$//')
        if [ -n "${_pu}" ] && ! printf '%s\n' "${_valid_pu}" | grep -qx "${_pu}"; then
            efibootmgr --quiet --bootnum "${_idx}" --delete-bootnum 2>/dev/null || true
        fi
    done

    # 双保险：显式确保新系统 EFI 启动项位于 NVRAM 最前
    if [ "${distro}" = "ubuntu" ]; then
        _efi_name="ubuntu"
    else
        _efi_name="debian"
    fi
    _efi_file="grubx64.efi"
    [ "${deb_arch}" = "arm64" ] && _efi_file="grubaa64.efi"
    if [ -f "/os/boot/efi/EFI/${_efi_name}/${_efi_file}" ]; then
        _efi_loader="\\EFI\\${_efi_name}\\${_efi_file}"
        _new_boot_id=$(efibootmgr --create \
            --disk "/dev/${DISK}" \
            --part 1 \
            --label "${_efi_name}" \
            --loader "${_efi_loader}" 2>/dev/null \
            | grep -E '^Boot[0-9a-fA-F]{4}' | tail -n 1 \
            | awk '{print $1}' | sed -e 's/^Boot//' -e 's/\*$//' || true)
        if [ -n "${_new_boot_id}" ]; then
            efibootmgr --quiet --remove-dups 2>/dev/null || true
            info "已注册 UEFI 启动项: ${_efi_name} (Boot${_new_boot_id})"
        fi
    fi
else
    chroot /os grub-install --target=i386-pc "/dev/${DISK}"
fi

# 按新分区表与新 /etc/fstab 重建全部内核的 initramfs（消除 dracut/initramfs-tools 残留旧镜像 UUID）
if chroot /os sh -c 'command -v update-initramfs >/dev/null 2>&1'; then
    info "正在按新分区配置重建 initramfs..."
    chroot /os update-initramfs -u -k all
elif chroot /os sh -c 'command -v dracut >/dev/null 2>&1'; then
    info "正在按新分区配置重建 initramfs (dracut)..."
    chroot /os dracut --regenerate-all --force
fi

chroot /os update-grub

# 引导完整性硬校验：确保内核、initrd 与 grub.cfg Linux 启动项均存在后再放行重启
if ! find /os/boot -maxdepth 1 \( -type f -o -type l \) -name 'vmlinuz*' 2>/dev/null | grep -q .; then
    die "引导校验失败：/os/boot 下未检测到内核文件 (vmlinuz*)，已中止重启，请通过应急 SSH 排查 /var/log/zrebuild.log。"
fi
if ! find /os/boot -maxdepth 1 \( -type f -o -type l \) \( -name 'initrd*' -o -name 'initramfs*' \) 2>/dev/null | grep -q .; then
    die "引导校验失败：/os/boot 下未检测到初始内存盘 (initrd*/initramfs*)，已中止重启，请通过应急 SSH 排查 /var/log/zrebuild.log。"
fi
if ! grep -qE '^[[:space:]]*menuentry[[:space:]]' /os/boot/grub/grub.cfg 2>/dev/null \
    || ! grep -qE '^[[:space:]]*linux(efi)?[[:space:]]+/' /os/boot/grub/grub.cfg 2>/dev/null; then
    die "引导校验失败：/os/boot/grub/grub.cfg 缺失或不含有效 Linux 启动项，已中止重启，请通过应急 SSH 排查 /var/log/zrebuild.log。"
fi

# 清理临时 swapfile
if ${SWAP_CREATED} && [ -f /os/swapfile ]; then
    swapoff /os/swapfile 2>/dev/null || true
    rm -f /os/swapfile
fi

# 创建新系统正式 /swapfile（默认 256MB，swap_mb=0 跳过）
if [ "${swap_mb:-256}" -gt 0 ]; then
    info "正在为新系统创建 /swapfile (${swap_mb}MB)..."
    dd if=/dev/zero of=/os/swapfile bs=1M count="${swap_mb}" status=none 2>/dev/null \
        || dd if=/dev/zero of=/os/swapfile bs=1M count="${swap_mb}"
    chmod 600 /os/swapfile
    mkswap /os/swapfile >/dev/null
    printf '/swapfile none swap sw 0 0\n' >> /os/etc/fstab
fi

# --hold 2：保留 /os 挂载，不重启
if [ "${hold:-0}" = "2" ]; then
    info "--hold 2 生效：安装已完成，/os 仍保持挂载供人工检查，未执行自动重启。"
    exit 0
fi

info "安装完成，正在卸载文件系统并重启进入新系统..."
sync
if ${IS_EFI} && [ -d /os/sys/firmware/efi/efivars ]; then
    umount /os/sys/firmware/efi/efivars 2>/dev/null || true
fi
umount /os/run 2>/dev/null || true
umount /os/sys 2>/dev/null || true
umount /os/proc 2>/dev/null || true
umount /os/dev/pts 2>/dev/null || true
umount /os/dev 2>/dev/null || true
if ${IS_EFI}; then
    umount /os/boot/efi 2>/dev/null || true
fi
umount /os 2>/dev/null || true
sync
reboot
__INSTALL_EOF__
    chmod 755 "${dst}"
}

build_custom_initrd() {
    WORK_DIR="$(mktemp -d "${WORK_DIR_BASE}.XXXXXX")"
    trap cleanup_workdir EXIT

    local initrd_dir="${WORK_DIR}/initrd"
    mkdir -p "${initrd_dir}"

    info "正在下载 Alpine netboot 内核与 initramfs..."
    curl -fSL -A Wget --retry 3 --connect-timeout 15 -o /reinstall-vmlinuz "${ALPINE_VMLINUZ}" \
        || die "下载 Alpine vmlinuz 失败: ${ALPINE_VMLINUZ}"
    curl -fSL -A Wget --retry 3 --connect-timeout 15 -o "${WORK_DIR}/initramfs.gz" "${ALPINE_INITRD}" \
        || die "下载 Alpine initramfs 失败: ${ALPINE_INITRD}"

    info "正在解压并注入脚本与 /configs/ ..."
    (
        cd "${initrd_dir}"
        zcat "${WORK_DIR}/initramfs.gz" | cpio -idm --quiet
    )

    [[ -f "${initrd_dir}/init" ]] || die "Alpine initramfs 解压异常：未找到 /init。"

    # 注入两段内嵌脚本
    emit_net_init_script "${initrd_dir}/initrd-network.sh"
    emit_install_script "${initrd_dir}/trans.sh"

    # 写入 /configs/ 数据契约
    local cfg_dir="${initrd_dir}/configs"
    mkdir -p "${cfg_dir}"
    {
        printf 'distro=%s\n' "$(shell_quote "${DISTRO}")"
        printf 'releasever=%s\n' "$(shell_quote "${RELEASEVER}")"
        printf 'codename=%s\n' "$(shell_quote "${CODENAME}")"
        printf 'deb_arch=%s\n' "$(shell_quote "${DEB_ARCH}")"
        printf 'img_url=%s\n' "$(shell_quote "${IMG_URL}")"
        printf 'mirror=%s\n' "$(shell_quote "${MIRROR}")"
        printf 'apt_mirror=%s\n' "$(shell_quote "${APT_MIRROR}")"
        printf 'swap_mb=%s\n' "$(shell_quote "${SWAP_MB}")"
        printf 'is_in_china=%s\n' "$(shell_quote "${IS_IN_CHINA}")"
        printf 'is_virt=%s\n' "$(shell_quote "${IS_VIRT}")"
        printf 'main_disk_id=%s\n' "$(shell_quote "${MAIN_DISK_ID}")"
        printf 'username=%s\n' "$(shell_quote "${USERNAME}")"
        printf 'ssh_port=%s\n' "$(shell_quote "${SSH_PORT}")"
        printf 'hostname=%s\n' "$(shell_quote "${HOSTNAME_VAL}")"
        printf 'dns=%s\n' "$(shell_quote "${DNS_INPUT}")"
        printf 'host_dns=%s\n' "$(shell_quote "${HOST_DNS}")"
        printf 'proxy=%s\n' "$(shell_quote "${PROXY}")"
        printf 'minimal=%s\n' "$(shell_quote "${MINIMAL}")"
        printf 'hold=%s\n' "$(shell_quote "${HOLD}")"
    } > "${cfg_dir}/env.conf"

    printf '%s\n' "${NET_RECORDS[@]}" > "${cfg_dir}/net.conf"

    if [[ -n "${SSH_KEYS_CONTENT}" ]]; then
        printf '%s' "${SSH_KEYS_CONTENT}" > "${cfg_dir}/ssh_keys"
        chmod 600 "${cfg_dir}/ssh_keys"
    else
        local hashed
        hashed="$(hash_password_sha512 "${PASSWORD}")"
        printf '%s\n' "${hashed}" > "${cfg_dir}/password.sha512"
        chmod 600 "${cfg_dir}/password.sha512"
    fi

    # 修补 udhcpc default.script 以支持 onlink 网关
    if [[ -f "${initrd_dir}/usr/share/udhcpc/default.script" ]]; then
        sed -Ei 's,(0\.0\.0\.0/0),"\1 onlink",' "${initrd_dir}/usr/share/udhcpc/default.script" || true
    fi

    # 强断言修补 Alpine /init（未命中注入点立刻中止，不修改引导！）
    local init_file="${initrd_dir}/init"
    local tmp_init="${WORK_DIR}/init.patched"
    local hit_net=0
    local hit_sw=0

    awk '
        {
            if ($0 ~ /^exec (\/bin\/busybox )?switch_root/) {
                print "    cp /trans.sh \"$sysroot/etc/local.d/reinstall.start\""
                print "    chmod +x \"$sysroot/etc/local.d/reinstall.start\""
                print "    mkdir -p \"$sysroot/etc/runlevels/default\""
                print "    ln -sf /etc/init.d/local \"$sysroot/etc/runlevels/default/local\""
                print "    if [ -n \"${http_proxy:-}\" ]; then"
                print "        mkdir -p \"$sysroot/etc/conf.d\""
                print "        {"
                print "            printf '\''export http_proxy=\"%s\"\\n'\'' \"$http_proxy\""
                print "            printf '\''export https_proxy=\"%s\"\\n'\'' \"${https_proxy:-$http_proxy}\""
                print "            printf '\''export HTTP_PROXY=\"%s\"\\n'\'' \"$http_proxy\""
                print "            printf '\''export HTTPS_PROXY=\"%s\"\\n'\'' \"${https_proxy:-$http_proxy}\""
                print "            printf '\''export no_proxy=\"localhost,127.0.0.1,::1\"\\n'\''"
                print "        } >> \"$sysroot/etc/conf.d/modloop\""
                print "    fi"
                print "    if [ -d /configs ]; then cp -r /configs \"$sysroot/\" && rm -rf /configs; fi"
                print "    # __ZREBUILD_HOOK_SWITCH_ROOT__"
            }
            print $0
            if ($0 ~ /configure_ip\(\)/) {
                print "    depmod"
                print "    [ -d /sys/module/ipv6 ] || modprobe ipv6"
                print "    if [ -f /configs/env.conf ]; then"
                print "        _zr_proxy=$(sed -n \"s/^proxy='\''\\(.*\\)'\''$/\\1/p\" /configs/env.conf | head -n 1)"
                print "        if [ -n \"$_zr_proxy\" ]; then"
                print "            export http_proxy=\"$_zr_proxy\" https_proxy=\"$_zr_proxy\" HTTP_PROXY=\"$_zr_proxy\" HTTPS_PROXY=\"$_zr_proxy\""
                print "            export no_proxy=\"localhost,127.0.0.1,::1\""
                print "        fi"
                print "        unset _zr_proxy"
                print "    fi"
                print "    /initrd-network.sh"
                print "    MAC_ADDRESS=1"
                print "    return"
                print "    # __ZREBUILD_HOOK_NET__"
            }
            if ($0 ~ /Launching initramfs emergency recovery shell/) {
                print "    (cd /dev/netconf 2>/dev/null && grep -r . . >&2 || true)"
            }
        }
    ' "${init_file}" > "${tmp_init}"

    hit_net="$(grep -c '__ZREBUILD_HOOK_NET__' "${tmp_init}" || true)"
    hit_sw="$(grep -c '__ZREBUILD_HOOK_SWITCH_ROOT__' "${tmp_init}" || true)"

    if (( hit_net < 1 || hit_sw < 1 )); then
        die "Alpine /init 注入点断言失败（configure_ip=${hit_net}, switch_root=${hit_sw}），上游格式可能已变更，已中止且未改动引导！"
    fi
    mv -f "${tmp_init}" "${init_file}"
    chmod 755 "${init_file}"

    info "正在重新打包 /reinstall-initrd ..."
    (
        cd "${initrd_dir}"
        find . | cpio --quiet -o -H newc -R 0:0 | gzip -1 > /reinstall-initrd
    )
    ok "定制 initrd 已生成: /reinstall-initrd"
}

# ============================================================
# 一次性引导接管（UEFI BootNext / BIOS custom.cfg + grub-reboot）
# ============================================================
compute_boot_file_prefix() {
    local fs_type
    fs_type="$(findmnt -no FSTYPE -T / 2>/dev/null | head -n 1 || true)"
    if [[ "${fs_type}" == "btrfs" ]] && command -v btrfs >/dev/null 2>&1; then
        local subvol
        subvol="$(btrfs subvolume show / 2>/dev/null | head -n 1 | tr -d '[:space:]' || true)"
        if [[ -n "${subvol}" && "${subvol}" != "/" ]]; then
            printf '/%s/' "${subvol#/}"
            return 0
        fi
    fi
    printf '/'
}

setup_bootloader() {
    local prefix vmlinuz_path initrd_path cmdline is_btrfs=false
    prefix="$(compute_boot_file_prefix)"
    vmlinuz_path="${prefix}reinstall-vmlinuz"
    initrd_path="${prefix}reinstall-initrd"
    [[ "$(findmnt -no FSTYPE -T / 2>/dev/null | head -n 1 || true)" == "btrfs" ]] && is_btrfs=true

    cmdline="alpine_repo=${ALPINE_REPO} modloop=${ALPINE_MODLOOP}"
    if [[ -n "${CONSOLE_ARGS}" ]]; then
        cmdline="${CONSOLE_ARGS} ${cmdline}"
    fi

    if ${IS_EFI}; then
        find_efi_mount || die "UEFI 模式下未找到已挂载的 FAT/VFAT EFI 分区。"
        local efi_sub="${EFI_MOUNT}/EFI/${EFI_DIR_NAME}"
        mkdir -p "${efi_sub}"

        info "正在下载独立 UEFI GRUB (${FEDORA_GRUB_EFI_FILE})..."
        curl -fSL --retry 3 --connect-timeout 15 -o "${efi_sub}/${FEDORA_GRUB_EFI_FILE}" "${FEDORA_GRUB_EFI_URL}" \
            || die "下载 ${FEDORA_GRUB_EFI_URL} 失败。"

        cat <<EOF > "${efi_sub}/grub.cfg"
set timeout=3
set default=0
menuentry "${EFI_LABEL}" {
    insmod lvm
    insmod all_video
$( ${is_btrfs} && echo "    set btrfs_relative_path=n" )
    search --no-floppy --file --set=root ${vmlinuz_path}
    linux ${vmlinuz_path} ${cmdline}
    initrd ${initrd_path}
}
EOF

        # 获取 EFI 分区所在磁盘与分区号（读取 sysfs，兼容 Debian 12 util-linux 2.38 无 lsblk PARTN 列）
        local efi_dev efi_dev_name efi_disk efi_part
        efi_dev="$(findmnt -no SOURCE -T "${efi_sub}" | grep '^/dev/' | head -n 1 || true)"
        [[ -n "${efi_dev}" ]] || die "无法定位 EFI 分区块设备。"
        efi_dev="$(readlink -f "${efi_dev}" 2>/dev/null || printf '%s' "${efi_dev}")"
        efi_dev_name="${efi_dev#/dev/}"
        efi_disk="$(lsblk -no PKNAME "${efi_dev}" | head -n 1 || true)"
        if [[ -r "/sys/class/block/${efi_dev_name}/partition" ]]; then
            efi_part="$(cat "/sys/class/block/${efi_dev_name}/partition" 2>/dev/null || true)"
        else
            efi_part="$(grep -oE '[0-9]+$' <<< "${efi_dev_name}" || true)"
        fi
        [[ -n "${efi_disk}" && "${efi_part}" =~ ^[0-9]+$ ]] || die "无法解析 EFI 磁盘/分区号: ${efi_dev}"

        # 清理旧的同名条目后创建并设为 BootNext
        local old_idx
        while IFS= read -r old_idx; do
            if [[ -n "${old_idx}" ]]; then
                efibootmgr --quiet --bootnum "${old_idx}" --delete-bootnum 2>/dev/null || true
            fi
        done < <(
            efibootmgr 2>/dev/null \
                | grep -E '^Boot[0-9a-fA-F]{4}' \
                | grep -E "[[:space:]]${EFI_LABEL}(\\b|$)" \
                | awk '{print $1}' | sed -e 's/^Boot//' -e 's/\*$//' || true
        )

        local res new_id
        res="$(efibootmgr --create-only \
            --disk "/dev/${efi_disk}" \
            --part "${efi_part}" \
            --label "${EFI_LABEL}" \
            --loader "\\EFI\\${EFI_DIR_NAME}\\${FEDORA_GRUB_EFI_FILE}")" \
            || die "efibootmgr 创建启动项失败。"
        new_id="$(grep -E '^Boot[0-9a-fA-F]{4}' <<< "${res}" \
            | grep -E "[[:space:]]${EFI_LABEL}(\\b|$)" \
            | tail -n 1 \
            | awk '{print $1}' | sed -e 's/^Boot//' -e 's/\*$//' || true)"
        [[ -n "${new_id}" ]] || die "无法解析新建的 UEFI BootNum。"
        efibootmgr --bootnext "${new_id}" >/dev/null || die "设置 BootNext=${new_id} 失败。"
        ok "UEFI 一次性引导已就绪 (BootNext=${new_id}, label=${EFI_LABEL})。"
    else
        detect_bios_grub
        local grub_cfg="${BIOS_GRUB_DIR}/grub.cfg"
        # 校验 grub.cfg 是否确实加载了 custom.cfg
        if ! grep -q 'custom\.cfg' "${grub_cfg}" 2>/dev/null; then
            warn "检测到 ${grub_cfg} 未引用 custom.cfg，尝试重新生成 grub.cfg..."
            if command -v update-grub >/dev/null 2>&1; then
                update-grub >/dev/null 2>&1 || true
            else
                "${GRUB_CMD}-mkconfig" -o "${grub_cfg}" >/dev/null 2>&1 || true
            fi
            if ! grep -q 'custom\.cfg' "${grub_cfg}" 2>/dev/null; then
                die "宿主 ${grub_cfg} 缺少 custom.cfg 加载段（41_custom），中止以避免重启后无法进入装机环境！"
            fi
        fi

        touch "${BIOS_CUSTOM_CFG}"
        remove_bios_mark_block "${BIOS_CUSTOM_CFG}"
        cat <<EOF >> "${BIOS_CUSTOM_CFG}"
${BOOT_MARK_BEGIN}
set timeout_style=menu
set timeout=5
menuentry "${BIOS_ENTRY_NAME}" --unrestricted {
    insmod lvm
    insmod all_video
$( ${is_btrfs} && echo "    set btrfs_relative_path=n" )
    search --no-floppy --file --set=root ${vmlinuz_path}
    linux ${vmlinuz_path} ${cmdline}
    initrd ${initrd_path}
}
${BOOT_MARK_END}
EOF
        "${GRUB_CMD}-reboot" "${BIOS_ENTRY_NAME}" || die "执行 ${GRUB_CMD}-reboot 失败。"
        ok "BIOS 一次性引导已就绪 (${BIOS_CUSTOM_CFG}, next_entry=${BIOS_ENTRY_NAME})。"
    fi
}

print_final_summary() {
    echo ""
    echo "================================================================"
    ok "重装引导准备完成！请执行 'reboot' 开始重装。"
    echo "----------------------------------------------------------------"
    echo "  目标系统 : ${DISTRO} ${RELEASEVER} (${CODENAME}) ${DEB_ARCH}"
    echo "  主盘指纹 : /dev/${MAIN_DISK_NAME} (PTUUID=${MAIN_DISK_ID})"
    echo "  用户名   : ${USERNAME}"
    local swap_desc="禁用"
    if (( SWAP_MB > 0 )); then
        swap_desc="${SWAP_MB} MB (/swapfile)"
    fi
    echo "  SSH 端口 : ${SSH_PORT}"
    echo "  APT 源   : ${APT_MIRROR:-官方默认源}"
    echo "  Swapfile : ${swap_desc}"
    if [[ -n "${SSH_KEYS_CONTENT}" ]]; then
        echo "  登录方式 : SSH 公钥（已禁用密码登录）"
    elif ${PASSWORD_GENERATED}; then
        printf '  登录密码 : %b%s%b （仅显示一次，请立即保存！）\n' "${C_RED}" "${PASSWORD}" "${C_RESET}"
    else
        echo "  登录密码 : 已按指定密码生成 SHA-512 哈希写入 initrd"
    fi
    if [[ -n "${PROXY}" ]]; then
        echo "  装机代理 : ${PROXY} （仅装机期生效，新系统保持纯净）"
    fi
    if (( HOLD > 0 )); then
        echo "  调试模式 : --hold ${HOLD}"
    fi
    echo "----------------------------------------------------------------"
    echo "  如需撤销，在重启前执行：bash ${SCRIPT_NAME} reset"
    echo "================================================================"
}

# ============================================================
# 主流程
# ============================================================
main() {
    parse_args "$@"

    if [[ "${ACTION}" == "wizard" ]]; then
        interactive_wizard
    fi

    if [[ "${ACTION}" == "reset" ]]; then
        check_host_env
        do_reset
        exit 0
    fi

    validate_args
    apply_proxy_env
    check_host_env

    # 处理登录凭据（不落盘明文密码）
    if [[ -n "${SSH_KEY_INPUT}" ]]; then
        resolve_ssh_keys "${SSH_KEY_INPUT}"
    elif [[ -z "${PASSWORD}" ]]; then
        PASSWORD="$(generate_random_password)"
        PASSWORD_GENERATED=true
    fi

    detect_region
    collect_main_disk
    collect_netconf
    resolve_alpine
    if [[ "${DISTRO}" == "debian" ]]; then
        resolve_debian
    else
        resolve_ubuntu
    fi
    resolve_fedora_grub_efi
    probe_all_urls
    detect_consoles

    build_custom_initrd
    setup_bootloader
    print_final_summary
}

main "$@"
